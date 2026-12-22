use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use std::net::Ipv4Addr;
use tokio::io::AsyncReadExt;

/// NET_EXTEND 握手里网关下发的隧道参数。
/// 网关不下发 MTU，也不下发 DNS：协议里没有这两个头。
#[derive(Debug, Default, PartialEq)]
pub struct TunnelParams {
    /// IPADDRESS：分配给本次隧道的 IPv4 地址。
    pub address: Option<Ipv4Addr>,
    /// SUBNETMASK：内网掩码长度，以十进制前缀位数下发（例如 24）。
    pub prefix_len: Option<u8>,
    /// ROUTES：分号分隔的 `ip/掩码` 列表，即网关授权的内网网段。
    pub routes: Vec<Ipv4Net>,
    /// 无法解析的 ROUTES 条目，保留原样用于提示，不参与安装。
    pub unparsed_routes: Vec<String>,
}

fn parse_routes(value: &str, params: &mut TunnelParams) -> Result<()> {
    for entry in value.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        ensure!(
            params.routes.len() + params.unparsed_routes.len() < crate::platform::MAX_ROUTES,
            "Too many gateway routes"
        );
        match entry.parse::<Ipv4Net>() {
            // 网关常把主机位一起下发（10.1.2.3/24），取其网络地址。
            Ok(net) => params.routes.push(net.trunc()),
            Err(_) => params.unparsed_routes.push(entry.to_owned()),
        }
    }
    Ok(())
}

pub async fn read_handshake<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(TunnelParams, Vec<u8>)> {
    let mut data = Vec::new();
    let mut search_from = 0;
    let end = loop {
        if let Some(offset) = data[search_from..]
            .windows(4)
            .position(|s| s == b"\r\n\r\n")
        {
            let i = search_from + offset;
            ensure!(i <= 65532, "Tunnel headers too large");
            break i;
        }
        ensure!(data.len() < 65536, "Tunnel headers too large");
        search_from = data.len().saturating_sub(3);
        let mut buf = [0; 4096];
        let n = stream.read(&mut buf).await?;
        ensure!(n != 0, "Gateway closed tunnel handshake");
        data.extend_from_slice(&buf[..n]);
    };
    let headers = std::str::from_utf8(&data[..end]).context("Invalid tunnel headers")?;
    let mut lines = headers.split("\r\n");
    let mut status = lines.next().unwrap_or("").splitn(3, ' ');
    ensure!(
        matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1"))
            && status.next() == Some("200")
            && status
                .next()
                .is_none_or(|reason| !reason.chars().any(char::is_control)),
        "NET_EXTEND rejected"
    );
    let mut params = TunnelParams::default();
    for line in lines {
        let (key, val) = line.split_once(':').context("Malformed tunnel header")?;
        let val = val.trim();
        ensure!(
            !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                && !val.chars().any(char::is_control),
            "Invalid tunnel header"
        );
        if key.eq_ignore_ascii_case("IPADDRESS") {
            ensure!(params.address.is_none(), "Duplicate tunnel IP address");
            let address = val.parse().context("Invalid assigned IPv4 address")?;
            crate::platform::validate_assigned_address(address)?;
            params.address = Some(address);
        } else if key.eq_ignore_ascii_case("SUBNETMASK") {
            ensure!(params.prefix_len.is_none(), "Duplicate tunnel subnet mask");
            let prefix: u8 = val.parse().context("Invalid assigned subnet mask")?;
            ensure!(prefix <= 32, "Assigned subnet mask out of range: {prefix}");
            params.prefix_len = Some(prefix);
        } else if key.eq_ignore_ascii_case("ROUTES") {
            parse_routes(val, &mut params)?;
        }
    }
    ensure!(params.address.is_some(), "Tunnel IPADDRESS header missing");
    Ok((params, data[end + 4..].to_vec()))
}

#[derive(Default)]
pub struct Frames {
    buffer: Vec<u8>,
    used: usize,
}

impl Frames {
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.push(data);
        let mut packets = Vec::new();
        while let Some(packet) = self.next_packet()? {
            packets.push(packet.to_vec());
        }
        Ok(packets)
    }

    /// Compact only between reads, keeping complete packets borrowed until consumed.
    pub fn push(&mut self, data: &[u8]) {
        self.buffer.drain(..self.used);
        self.used = 0;
        self.buffer.extend_from_slice(data);
    }

    pub fn next_packet(&mut self) -> Result<Option<&[u8]>> {
        let b = &self.buffer[self.used..];
        if b.len() >= 4 {
            ensure!(b[0..2] == [1, 0], "Unsupported H3C frame type");
            let len = u16::from_be_bytes([b[2], b[3]]) as usize;
            ensure!(len >= 20, "Invalid H3C frame length");
            if b.len() < len + 4 {
                return Ok(None);
            }
            validate_ipv4(&b[4..len + 4])?;
            self.used += len + 4;
            return Ok(Some(&b[4..len + 4]));
        }
        Ok(None)
    }
}

fn validate_ipv4(packet: &[u8]) -> Result<()> {
    ensure!(
        packet.len() >= 20 && packet.len() <= 65535 && packet[0] >> 4 == 4,
        "Only valid IPv4 packets are supported"
    );
    let header_len = usize::from(packet[0] & 15) * 4;
    ensure!(
        header_len >= 20
            && header_len <= packet.len()
            && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len(),
        "Malformed IPv4 packet"
    );
    Ok(())
}

pub fn frame(packet: &[u8]) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    append_frame(&mut b, packet)?;
    Ok(b)
}

pub fn append_frame(b: &mut Vec<u8>, packet: &[u8]) -> Result<()> {
    validate_ipv4(packet)?;
    b.reserve(packet.len() + 4);
    b.extend_from_slice(&[1, 0]);
    b.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    b.extend_from_slice(packet);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrowed_frames_preserve_order_across_reads() {
        let mut first = vec![0; 64];
        first[0] = 0x45;
        first[2..4].copy_from_slice(&64u16.to_be_bytes());
        let mut second = first.clone();
        second[63] = 1;
        let mut wire = Vec::new();
        append_frame(&mut wire, &first).unwrap();
        append_frame(&mut wire, &second).unwrap();
        for split in 0..=wire.len() {
            let mut decoder = Frames::default();
            let mut packets = Vec::new();
            for data in [&wire[..split], &wire[split..]] {
                decoder.push(data);
                while let Some(packet) = decoder.next_packet().unwrap() {
                    packets.push(packet.to_vec());
                }
            }
            assert_eq!(packets, [&first, &second].map(|p| p.clone()));
        }
    }
}
