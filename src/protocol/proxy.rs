use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const MAX_HEADER: usize = 8192;

pub(super) async fn connect(
    addresses: &[std::net::SocketAddr],
    host: &str,
    port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(addresses).await?;
    stream.set_nodelay(true)?;
    let target = format!("{host}:{port}");
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut received = Vec::new();
    let mut buffer = [0; 1024];
    let mut search_from = 0;
    loop {
        let n = stream.read(&mut buffer).await?;
        ensure!(n > 0, "Proxy closed connection during CONNECT");
        received.extend_from_slice(&buffer[..n]);
        ensure!(
            received.len() <= MAX_HEADER,
            "Proxy CONNECT response too large"
        );
        if let Some(offset) = received[search_from..]
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
        {
            let end = search_from + offset;
            ensure!(
                end + 4 == received.len(),
                "Unexpected bytes after proxy CONNECT header"
            );
            validate_response(&received[..end])?;
            return Ok(stream);
        }
        search_from = received.len().saturating_sub(3);
    }
}

fn validate_response(header: &[u8]) -> Result<()> {
    let header = std::str::from_utf8(header).context("Invalid proxy CONNECT response")?;
    let mut lines = header.split("\r\n");
    let mut status = lines.next().unwrap_or_default().splitn(3, ' ');
    ensure!(
        matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1"))
            && status.next() == Some("200")
            && status
                .next()
                .is_none_or(|reason| !reason.chars().any(char::is_control)),
        "Proxy CONNECT rejected or malformed"
    );
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .context("Malformed proxy CONNECT header")?;
        hyper::header::HeaderName::from_bytes(name.as_bytes())
            .context("Malformed proxy CONNECT header name")?;
        hyper::header::HeaderValue::from_str(value.trim_matches([' ', '\t']))
            .context("Malformed proxy CONNECT header value")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_header_are_parsed_without_echoing_proxy_text() {
        assert!(validate_response(b"HTTP/1.1 200 Connection established\r\nServer: proxy").is_ok());
        for invalid in [
            "HTTP/1.1 407 200 fake",
            "INVALID 200 OK",
            "HTTP/1.1 200 OK\r\nnot-a-header",
            "HTTP/1.1 200 \x1b[2J",
        ] {
            assert!(validate_response(invalid.as_bytes()).is_err());
        }
    }
}
