use super::{MAX_BODY, Session};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, client::conn::http1};
use hyper_util::rt::TokioIo;
use reqwest::cookie::CookieStore;
use url::Url;
use zeroize::Zeroizing;

pub(super) struct Connection {
    gateway: Url,
    sender: http1::SendRequest<Full<Bytes>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Session {
    async fn control_connection(&self) -> Result<Connection> {
        let stream = self.tls_stream().await?;
        let (sender, connection) = http1::Builder::new()
            .max_buf_size(32 * 1024)
            .max_headers(64)
            .handshake(TokioIo::new(stream))
            .await?;
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Connection {
            gateway: self.gateway.clone(),
            sender,
            task,
        })
    }

    pub(super) async fn single_request(
        &self,
        url: &Url,
        body: Option<Zeroizing<String>>,
        discovery: bool,
        content_type: &str,
    ) -> Result<(hyper::StatusCode, hyper::HeaderMap, Vec<u8>)> {
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let mut req = Request::builder()
            .method(if body.is_some() { "POST" } else { "GET" })
            .uri(path)
            .header("Host", authority)
            .header(
                "User-Agent",
                if discovery {
                    "SSLVPN-Client/3.0"
                } else {
                    "SSLVPN-Client/7.0"
                },
            );
        if let Some(mut cookie) = self.jar.cookies(url) {
            cookie.set_sensitive(true);
            req = req.header("Cookie", cookie);
        }
        if body.is_some() {
            req = req.header("Content-Type", content_type);
        }
        let mut req = req.body(Full::new(body.map(Bytes::from_owner).unwrap_or_default()))?;
        let mut cache = self.control.lock().await;
        let mut connection = match cache.take() {
            Some(c) if c.gateway == self.gateway && !c.sender.is_closed() => c,
            _ => self.control_connection().await?,
        };
        if connection.sender.ready().await.is_err() {
            connection = self.control_connection().await?;
            connection.sender.ready().await?;
        }
        let res = match connection.sender.try_send_request(req).await {
            Ok(res) => res,
            Err(mut err) => {
                // Retry only if Hyper proves that no request was serialized.
                req = err.take_message().context("Gateway HTTP request failed")?;
                connection = self.control_connection().await?;
                connection.sender.ready().await?;
                connection.sender.send_request(req).await?
            }
        };
        let (parts, mut body) = res.into_parts();
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = body.frame().await {
            if let Ok(data) = chunk
                .context("Reading gateway response failed")?
                .into_data()
            {
                ensure!(
                    bytes.len() + data.len() <= MAX_BODY,
                    "Gateway response too large"
                );
                bytes.extend_from_slice(&data);
            }
        }
        if !connection.sender.is_closed()
            && parts.version == hyper::Version::HTTP_11
            && !parts.headers.get_all("connection").iter().any(|v| {
                v.to_str().is_ok_and(|s| {
                    s.split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("close"))
                })
            })
        {
            *cache = Some(connection);
        }
        Ok((parts.status, parts.headers, std::mem::take(&mut *bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{self, pki_types::PrivatePkcs8KeyDer},
    };

    #[tokio::test]
    async fn control_requests_reuse_verified_connection() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pin = format!("{:x}", Sha256::digest(cert.cert.der()));
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        ))
        .unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(Arc::new(config))
                .accept(tcp)
                .await
                .unwrap();
            for path in ["/first", "/second"] {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(tls.read_u8().await.unwrap());
                }
                assert!(header.starts_with(format!("GET {path} ").as_bytes()));
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    .await
                    .unwrap();
            }
        });
        let session = Session::new(base.clone(), None, Some(&pin), Duration::from_secs(3)).unwrap();
        for path in ["/first", "/second"] {
            assert_eq!(
                session
                    .request(base.join(path).unwrap(), None, false)
                    .await
                    .unwrap(),
                "OK"
            );
        }
        server.await.unwrap();
    }
}
