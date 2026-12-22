use super::{Tunnel, endpoint};
use anyhow::{Context, Result, bail, ensure};
use reqwest::cookie::{CookieStore, Jar};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use url::Url;
use zeroize::{Zeroize, Zeroizing};
pub struct Session {
    pub(super) gateway: Url,
    pub(super) jar: Arc<Jar>,
    tls: native_tls::TlsConnector,
    pin: Option<[u8; 32]>,
    pub timeout: Duration,
    keepalive: Option<Duration>,
    proxy: Option<Url>,
    pub(super) control: tokio::sync::Mutex<Option<super::control::Connection>>,
}

impl Session {
    pub fn new(
        gateway: Url,
        ca: Option<&[u8]>,
        pin: Option<&str>,
        timeout: Duration,
    ) -> Result<Self> {
        let gateway = super::gateway(gateway.as_str())?;
        let jar = Arc::new(Jar::default());
        let mut tls = native_tls::TlsConnector::builder();
        tls.min_protocol_version(Some(native_tls::Protocol::Tlsv12));
        if let Some(ca) = ca {
            tls.add_root_certificate(
                native_tls::Certificate::from_pem(ca).context("Invalid CA PEM")?,
            );
        }
        let pin = pin.map(parse_pin).transpose()?;
        if pin.is_some() {
            // Exact leaf-certificate verification occurs on this same stream,
            // before any HTTP data or credentials can be transmitted.
            tls.danger_accept_invalid_certs(true)
                .danger_accept_invalid_hostnames(true);
        }
        Ok(Self {
            gateway,
            jar,
            tls: tls.build()?,
            pin,
            timeout,
            keepalive: None,
            proxy: None,
            control: tokio::sync::Mutex::new(None),
        })
    }

    /// TCP 层保活间隔。协议只定义了数据帧（frames.rs 要求类型 [1,0]），
    /// 没有可用的应用层心跳，所以空闲连接只能靠 TCP keepalive 维持，
    /// 它同时负责探测对端已经消失但没有发 FIN 的死链路。
    pub fn with_keepalive(mut self, interval: Option<Duration>) -> Self {
        self.control.get_mut().take();
        self.keepalive = interval.filter(|d| !d.is_zero());
        self
    }

    /// HTTP CONNECT is supported; TLS to the proxy itself is not implemented.
    pub fn with_proxy(mut self, proxy: Option<Url>) -> Result<Self> {
        if let Some(url) = &proxy {
            ensure!(
                url.scheme() == "http"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.port() != Some(0),
                "Proxy must be http://host[:port] without credentials or path"
            );
        }
        self.control.get_mut().take();
        self.proxy = proxy;
        Ok(self)
    }

    /// Protect both the gateway and the actual transport endpoint from VPN routes.
    pub async fn protected_addresses(&self) -> Result<Vec<std::net::IpAddr>> {
        let mut addresses = Vec::new();
        for url in std::iter::once(&self.gateway).chain(self.proxy.iter()) {
            addresses.extend(self.resolve(url).await?.iter().map(|addr| addr.ip()));
        }
        ensure!(!addresses.is_empty(), "Transport did not resolve");
        addresses.sort_unstable();
        addresses.dedup();
        Ok(addresses)
    }

    async fn resolve(&self, url: &Url) -> Result<Vec<SocketAddr>> {
        let host = url.host_str().context("Missing transport hostname")?;
        let port = url
            .port_or_known_default()
            .context("Missing transport port")?;
        let addresses: Vec<_> = timeout(
            self.timeout,
            tokio::net::lookup_host((host.trim_matches(['[', ']']), port)),
        )
        .await??
        .collect();
        ensure!(!addresses.is_empty(), "Transport did not resolve");
        Ok(addresses)
    }

    pub fn tunnel_peer(stream: &Tunnel) -> Result<std::net::IpAddr> {
        Ok(stream.get_ref().get_ref().get_ref().peer_addr()?.ip())
    }

    pub(super) async fn tls_stream(&self) -> Result<Tunnel> {
        self.tls_stream_for_routes(&[]).await
    }

    pub(super) async fn tls_stream_for_routes(&self, routes: &[ipnet::Ipv4Net]) -> Result<Tunnel> {
        let host = self
            .gateway
            .host_str()
            .context("Missing gateway hostname")?;
        let port = self
            .gateway
            .port_or_known_default()
            .context("Missing gateway port")?;
        let gateway_addresses = if self.proxy.is_none() || !routes.is_empty() {
            self.resolve(&self.gateway).await?
        } else {
            Vec::new()
        };
        crate::platform::validate_routes(
            routes,
            &gateway_addresses
                .iter()
                .map(|addr| addr.ip())
                .collect::<Vec<_>>(),
        )?;
        let tcp: TcpStream = match &self.proxy {
            Some(proxy) => {
                let addresses = self.resolve(proxy).await?;
                crate::platform::validate_routes(
                    routes,
                    &addresses.iter().map(|addr| addr.ip()).collect::<Vec<_>>(),
                )?;
                timeout(self.timeout, super::proxy::connect(&addresses, host, port)).await??
            }
            None => {
                timeout(
                    self.timeout,
                    TcpStream::connect(gateway_addresses.as_slice()),
                )
                .await??
            }
        };
        tcp.set_nodelay(true)?;
        if let Some(interval) = self.keepalive {
            // with_retries 在 Windows 上不可用，只设置空闲时间与探测间隔。
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(interval)
                .with_interval(interval);
            socket2::SockRef::from(&tcp)
                .set_tcp_keepalive(&keepalive)
                .context("Cannot enable TCP keepalive")?;
        }
        let stream = timeout(
            self.timeout,
            tokio_native_tls::TlsConnector::from(self.tls.clone())
                .connect(host.trim_matches(['[', ']']), tcp),
        )
        .await??;
        if let Some(expected) = self.pin {
            let cert = stream
                .get_ref()
                .peer_certificate()?
                .context("Gateway did not present a certificate")?;
            let actual: [u8; 32] = Sha256::digest(cert.to_der()?).into();
            ensure!(
                actual == expected,
                "Gateway certificate fingerprint mismatch; no credentials sent"
            );
        }
        Ok(stream)
    }

    pub async fn request(&self, url: Url, body: Option<String>, discovery: bool) -> Result<String> {
        decode_response(self.request_bytes(url, body, discovery).await?)
    }

    pub(super) async fn request_sensitive(
        &self,
        url: Url,
        body: Option<Zeroizing<String>>,
        discovery: bool,
    ) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(decode_response(
            self.request_protected(url, body, discovery).await?,
        )?))
    }

    pub async fn request_bytes(
        &self,
        url: Url,
        body: Option<String>,
        discovery: bool,
    ) -> Result<Vec<u8>> {
        self.request_protected(url, body.map(Zeroizing::new), discovery)
            .await
    }

    async fn request_protected(
        &self,
        url: Url,
        mut body: Option<Zeroizing<String>>,
        discovery: bool,
    ) -> Result<Vec<u8>> {
        let mut current = endpoint(&self.gateway, url.as_str())?;
        for _ in 0..6 {
            let posted = body.is_some();
            let (status, headers, bytes) = timeout(
                self.timeout,
                self.single_request(&current, body.take(), discovery, "text/html"),
            )
            .await??;
            let mut bytes = Zeroizing::new(bytes);
            self.jar
                .set_cookies(&mut headers.get_all("set-cookie").iter(), &current);
            if status.is_redirection() {
                ensure!(
                    !posted,
                    "Login redirect requires gateway-specific adaptation"
                );
                let location = headers
                    .get("Location")
                    .context("Redirect without Location")?
                    .to_str()?;
                current = endpoint(&current, location)?;
                continue;
            }
            ensure!(
                status.is_success(),
                "Gateway returned HTTP {}",
                status.as_u16()
            );
            return Ok(std::mem::take(&mut *bytes));
        }
        bail!("Too many gateway redirects")
    }
}

fn decode_response(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes).map_err(|error| {
        error.into_bytes().zeroize();
        anyhow::anyhow!("Gateway XML is not UTF-8")
    })
}
pub fn parse_pin(value: &str) -> Result<[u8; 32]> {
    ensure!(
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "--servercert must be 64 SHA-256 hexadecimal characters"
    );
    let mut pin = [0; 32];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(pin)
}
