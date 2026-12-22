use super::{discovery::xml, *};
use anyhow::{Context, Result, bail, ensure};
use reqwest::cookie::CookieStore;
use std::time::Duration;
use tokio::{
    io::AsyncWriteExt,
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

/// 自动模式下两次抓取验证码之间的固定间隔。
const CAPTCHA_REFETCH_PAUSE: Duration = Duration::from_millis(300);

enum LoginOutcome {
    Success,
    VerifyCode,
    Other(String),
}

impl Session {
    pub async fn discover(&self, domain: Option<&str>) -> Result<GatewayInfo> {
        let body = self
            .request(endpoint(&self.gateway, "/svpn/index.cgi")?, None, true)
            .await?;
        let body = if let Some(url) = domain_endpoint(&self.gateway, &body, domain)? {
            self.request(url, None, false).await?
        } else {
            body
        };
        gateway_info(&self.gateway, &body)
    }

    pub async fn login(&self, info: &GatewayInfo, username: &str, password: &str) -> Result<()> {
        self.login_with_captcha(info, username, password, None)
            .await
    }

    pub async fn login_with_captcha(
        &self,
        info: &GatewayInfo,
        username: &str,
        password: &str,
        captcha: Option<&str>,
    ) -> Result<()> {
        ensure!(
            !info.extra_auth || (info.captcha.is_some() && captcha.is_some()),
            "Additional authentication requires a CAPTCHA or unsupported SMS/SSO flow"
        );
        match self.submit_login(info, username, password, captcha).await? {
            LoginOutcome::Success => Ok(()),
            LoginOutcome::VerifyCode => bail!("verification code rejected; no automatic retries"),
            LoginOutcome::Other(reason) => bail!("{reason}; no automatic retries"),
        }
    }

    /// 提交一次登录，返回可区分的结果（成功 / 验证码错 / 其它）。
    async fn submit_login(
        &self,
        info: &GatewayInfo,
        username: &str,
        password: &str,
        captcha: Option<&str>,
    ) -> Result<LoginOutcome> {
        let client = ClientInfo::local(&self.gateway).await?;
        let body = self
            .request_sensitive(
                info.login.clone(),
                Some(login_body_with_client(
                    username,
                    password,
                    captcha,
                    Some(&client),
                )),
                false,
            )
            .await?;
        if login_succeeded(&body)? {
            self.cookie()?;
            return Ok(LoginOutcome::Success);
        }
        let doc = xml(&body)?;
        match super::password_prompt::challenge_type(&doc) {
            Some("PROMPTPWD") => {
                self.continue_password_prompt(username, password).await?;
                return Ok(LoginOutcome::Success);
            }
            Some("CHANGEPWD") => bail!(
                "password change required by gateway; user action required; no automatic retries"
            ),
            _ => {}
        }
        let message = Zeroizing::new(super::errors::response_message(&doc));
        if super::errors::captcha_rejected(&message) {
            Ok(LoginOutcome::VerifyCode)
        } else {
            Ok(LoginOutcome::Other(authentication_summary(message.trim())))
        }
    }

    /// 全自动登录：内嵌 CNN 识别验证码，只在高置信时提交，低置信免费换图。
    /// 抓图不限次（最多 max_fetch 张），提交上限 max_submit 次（防锁定）。
    /// 每次重新抓图前固定间隔，避免连续请求触发网关风控。
    pub async fn login_auto(
        &self,
        info: &GatewayInfo,
        username: &str,
        password: &str,
        threshold: f32,
        max_fetch: usize,
        max_submit: usize,
    ) -> Result<()> {
        ensure!(
            (0.0..=1.0).contains(&threshold),
            "CAPTCHA confidence must be a finite number between 0 and 1"
        );
        ensure!(max_submit > 0, "CAPTCHA submission limit must be positive");
        let captcha_url = info
            .captcha
            .clone()
            .context("Gateway does not advertise a CAPTCHA endpoint for auto mode")?;
        let model = crate::captcha_cnn::Model::load();
        let mut submits = 0usize;
        let mut best_seen = 0f32;
        for attempt in 0..max_fetch {
            if attempt > 0 {
                sleep(CAPTCHA_REFETCH_PAUSE).await;
            }
            let bytes = self.request_bytes(captcha_url.clone(), None, false).await?;
            let Some((code, conf)) = model.solve(&bytes) else {
                continue; // 分割不出 4 个字形，换图
            };
            let code = Zeroizing::new(code);
            if conf > best_seen {
                best_seen = conf;
            }
            if !conf.is_finite() || conf < threshold {
                continue; // 低置信，免费换图
            }
            match self
                .submit_login(info, username, password, Some(&code))
                .await?
            {
                LoginOutcome::Success => {
                    eprintln!("CAPTCHA auto-solved (confidence {conf:.2})");
                    return Ok(());
                }
                LoginOutcome::VerifyCode => {
                    submits += 1;
                    eprintln!("CAPTCHA rejected (submit {submits}/{max_submit}); refetching");
                    if submits >= max_submit {
                        bail!(
                            "CAPTCHA auto-recognition failed {max_submit} submissions; stopping to avoid lockout"
                        );
                    }
                }
                LoginOutcome::Other(reason) => bail!("{reason}; no automatic retries"),
            }
        }
        bail!(
            "No high-confidence CAPTCHA within {max_fetch} fetches (best {best_seen:.2} < {threshold:.2})"
        );
    }

    pub(super) fn cookie(&self) -> Result<Zeroizing<String>> {
        let cookie = self
            .jar
            .cookies(&self.gateway)
            .context("Missing tunnel session cookie")?;
        let value = cookie.to_str()?;
        let mut matches = value
            .split(';')
            .filter_map(|v| v.trim().strip_prefix("svpnginfo="));
        ensure!(
            matches.next().is_some_and(|v| !v.is_empty()) && matches.next().is_none(),
            "Missing or ambiguous svpnginfo cookie"
        );
        ensure!(!value.contains(['\r', '\n']), "Invalid cookie header");
        Ok(Zeroizing::new(value.to_owned()))
    }

    pub async fn open_tunnel(&self) -> Result<(Tunnel, TunnelParams, Vec<u8>)> {
        self.open_tunnel_with_routes(&[]).await
    }

    pub async fn open_tunnel_with_routes(
        &self,
        routes: &[ipnet::Ipv4Net],
    ) -> Result<(Tunnel, TunnelParams, Vec<u8>)> {
        self.control.lock().await.take();
        let mut stream = self.tls_stream_for_routes(routes).await?;
        let authority = &self.gateway[url::Position::BeforeHost..url::Position::AfterPort];
        let request = Zeroizing::new(format!(
            "NET_EXTEND / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: SSLVPN-Client/7.0\r\nCookie: {}\r\nContent-Length: 0\r\n\r\n",
            self.cookie()?.as_str()
        ));
        timeout(self.timeout, stream.write_all(request.as_bytes())).await??;
        let (params, pending) = timeout(self.timeout, read_handshake(&mut stream)).await??;
        Ok((stream, params, pending))
    }

    pub async fn logout(&self, info: &GatewayInfo) {
        if let Some(url) = &info.logout {
            let _ = self.request(url.clone(), None, false).await;
        }
    }
}
