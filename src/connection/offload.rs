use anyhow::{Result, ensure};
use inode_cli::protocol::{Frames, Tunnel, append_frame};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tun_rs::{AsyncDevice, GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

pub(super) async fn forward(
    device: &AsyncDevice,
    stream: Tunnel,
    pending: Vec<u8>,
    write_timeout: Duration,
    mtu: u16,
) -> Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    let receive = async {
        let mut decoder = Frames::default();
        let mut buf = vec![0; 65536];
        let mut packets: Vec<_> = (0..IDEAL_BATCH_SIZE)
            .map(|_| Vec::with_capacity(usize::from(mtu) + VIRTIO_NET_HDR_LEN))
            .collect();
        let mut gro = GROTable::default();
        decoder.push(&pending);
        loop {
            let mut count = 0;
            while let Some(packet) = decoder.next_packet()? {
                let target = &mut packets[count];
                target.clear();
                target.resize(VIRTIO_NET_HDR_LEN, 0);
                target.extend_from_slice(packet);
                count += 1;
                if count == packets.len() {
                    device
                        .send_multiple(&mut gro, &mut packets[..count], VIRTIO_NET_HDR_LEN)
                        .await?;
                    count = 0;
                }
            }
            if count != 0 {
                device
                    .send_multiple(&mut gro, &mut packets[..count], VIRTIO_NET_HDR_LEN)
                    .await?;
            }
            let n = read.read(&mut buf).await?;
            ensure!(n > 0, "VPN gateway disconnected");
            decoder.push(&buf[..n]);
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let transmit = async {
        let mut raw = vec![0; 65535 + VIRTIO_NET_HDR_LEN];
        let mut packets = vec![vec![0; usize::from(mtu) + 64]; IDEAL_BATCH_SIZE];
        let mut sizes = vec![0; IDEAL_BATCH_SIZE];
        let mut batch = Vec::with_capacity(65539);
        loop {
            let count = device
                .recv_multiple(&mut raw, &mut packets, &mut sizes, 0)
                .await?;
            batch.clear();
            for (packet, &size) in packets[..count].iter().zip(&sizes) {
                if size != 0 && packet[0] >> 4 == 4 {
                    append_frame(&mut batch, &packet[..size])?;
                }
            }
            if !batch.is_empty() {
                tokio::time::timeout(write_timeout, write.write_all(&batch)).await??;
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {
        result = receive => result,
        result = transmit => result,
    }
}
