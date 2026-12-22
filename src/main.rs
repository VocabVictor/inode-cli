use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use inode_cli::{
    platform::{self, Platform},
    protocol::{self, Session},
};
use ipnet::Ipv4Net;
use serde::Serialize;
use std::{
    io::{self, Write},
    path::PathBuf,
    time::Duration,
};
use url::Url;
mod captcha;
mod connection;
mod credentials;
mod readiness;
use connection::connected;
use credentials::credentials;
use inode_cli::captcha_cnn;

#[derive(Parser)]
#[command(
    name = "inode",
    version,
    about = "Experimental H3C SSL VPN CLI for Windows, Linux and macOS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
#[derive(Subcommand)]
enum Commands {
    /// Inspect local prerequisites, without changing network configuration.
    Doctor,
    /// Discover gateway protocol without submitting credentials.
    Probe(GatewayArgs),
    /// Authenticate once and log out, without creating a TUN interface.
    Authenticate(LoginArgs),
    /// Connect in foreground; Ctrl+C removes this connection's interface/routes.
    Connect(ConnectArgs),
    /// [test] Recognize a CAPTCHA image file with the embedded CNN.
    CaptchaTest { file: PathBuf },
}
#[derive(Args)]
struct GatewayArgs {
    /// HTTPS VPN gateway (no path), e.g. https://vpn.example.com:443.
    gateway: String,
    /// Trusted organization CA certificate in PEM format.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Exact trusted server certificate SHA-256 fingerprint (64 hex characters).
    #[arg(long)]
    servercert: Option<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..=120))]
    timeout: u64,
    /// HTTP proxy for reaching the gateway, e.g. http://127.0.0.1:1080.
    /// Also read from INODE_PROXY. The CONNECT tunnel carries all traffic.
    #[arg(long)]
    proxy: Option<String>,
}
#[derive(Args)]
struct LoginArgs {
    #[command(flatten)]
    gateway: GatewayArgs,
    #[arg(long)]
    user: Option<String>,
    /// Read one password line from stdin instead of the terminal (automation).
    #[arg(long)]
    password_stdin: bool,
    /// Optionally save CAPTCHA; interactive terminals display it directly.
    #[arg(long)]
    captcha_file: Option<PathBuf>,
    /// Width of the inline color CAPTCHA in terminal columns.
    #[arg(long, default_value_t = 96, value_parser = clap::value_parser!(u32).range(40..=160))]
    captcha_columns: u32,
    /// Solve the CAPTCHA manually (default: automatic on-device recognition).
    #[arg(long)]
    manual_captcha: bool,
    /// Minimum confidence to submit an auto-recognized CAPTCHA (0-1).
    #[arg(long, default_value_t = 0.90, value_parser = parse_confidence)]
    captcha_confidence: f32,
}
#[derive(Args)]
struct ConnectArgs {
    #[command(flatten)]
    login: LoginArgs,
    /// Internal IPv4 network; repeat for more networks. DNS/default route are unchanged.
    #[arg(long)]
    route: Vec<Ipv4Net>,
    /// Consecutive tunnel reconnects before giving up; 0 exits on the first drop.
    #[arg(long, default_value_t = 5)]
    reconnect_attempts: u32,
    /// TCP keepalive interval in seconds for idle tunnels; 0 disables it.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(0..=3600))]
    keepalive: u64,
    /// Also install the routes the gateway advertises in its NET_EXTEND response.
    #[arg(long)]
    gateway_routes: bool,
    /// Tunnel interface MTU. The protocol carries no MTU, so this is a local choice.
    #[arg(long, default_value_t = 1400, value_parser = clap::value_parser!(u16).range(576..=1500))]
    mtu: u16,
    /// Enable Linux TUN segmentation and receive offload for bulk transfers.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    linux_offload: bool,
}

fn parse_confidence(value: &str) -> std::result::Result<f32, String> {
    let number: f32 = value
        .parse()
        .map_err(|_| "Invalid CAPTCHA confidence".to_owned())?;
    if (0.0..=1.0).contains(&number) {
        Ok(number)
    } else {
        Err("CAPTCHA confidence must be a finite number between 0 and 1".into())
    }
}

fn session_with_keepalive(args: &GatewayArgs, keepalive: Option<Duration>) -> Result<Session> {
    Ok(session(args)?.with_keepalive(keepalive))
}

fn session(args: &GatewayArgs) -> Result<Session> {
    let ca = args
        .ca
        .as_ref()
        .map(std::fs::read)
        .transpose()
        .context("Unable to read CA file")?;
    let proxy = args
        .proxy
        .clone()
        .or_else(|| std::env::var("INODE_PROXY").ok())
        .map(|p| Url::parse(&p))
        .transpose()
        .context("Invalid proxy URL")?;
    Session::new(
        protocol::gateway(&args.gateway)?,
        ca.as_deref(),
        args.servercert.as_deref(),
        Duration::from_secs(args.timeout),
    )?
    .with_proxy(proxy)
}

async fn login(args: &LoginArgs, connect: Option<&ConnectArgs>) -> Result<()> {
    credentials::protect_process().context("Unable to protect VPN credentials from core dumps")?;
    let keepalive = connect.map(|c| Duration::from_secs(c.keepalive));
    let s = session_with_keepalive(&args.gateway, keepalive)?;
    let info = s.discover(args.gateway.domain.as_deref()).await?;
    ensure!(
        !info.extra_auth || info.captcha.is_some(),
        "Gateway requires unsupported SMS/SSO authentication"
    );
    if let Some(connect) = connect {
        let ips = s.protected_addresses().await?;
        platform::validate_routes(&connect.route, &ips)?;
    }
    let (user, password) = credentials(args)?;
    if info.captcha.is_some() && !args.manual_captcha {
        // 全自动：内嵌 CNN 识别 + 置信门控 + 免费换图（抓图不限次，提交上限 3 防锁定）
        s.login_auto(&info, &user, &password, args.captcha_confidence, 60, 3)
            .await?;
    } else {
        let captcha = if let Some(url) = &info.captcha {
            let bytes = s.request_bytes(url.clone(), None, false).await?;
            ensure!(
                bytes.starts_with(b"\x89PNG")
                    || bytes.starts_with(b"GIF8")
                    || bytes.starts_with(b"\xff\xd8")
                    || bytes.starts_with(b"BM"),
                "Gateway did not return a supported CAPTCHA image"
            );
            captcha::display(&bytes, args.captcha_file.as_deref(), args.captcha_columns)?;
            print!("CAPTCHA: ");
            io::stdout().flush()?;
            let mut code = String::new();
            io::stdin().read_line(&mut code)?;
            ensure!(!code.trim().is_empty(), "CAPTCHA is required");
            Some(code.trim().to_owned())
        } else {
            None
        };
        s.login_with_captcha(&info, &user, &password, captcha.as_deref())
            .await?;
    }
    drop(password);
    let result = if let Some(args) = connect {
        connected(&s, args).await
    } else {
        println!("Authentication succeeded. No interface or routes created.");
        Ok(())
    };
    s.logout(&info).await;
    result
}

#[derive(Serialize)]
struct Health {
    os: &'static str,
    arch: &'static str,
    tun_driver_available: bool,
    note: &'static str,
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Doctor => {
            let platform = platform::current()?;
            let available = match platform {
                Platform::Linux => std::path::Path::new("/dev/net/tun").exists(),
                Platform::Macos => true,
                Platform::Windows => platform::wintun_path().is_ok(),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&Health {
                    os: std::env::consts::OS,
                    arch: std::env::consts::ARCH,
                    tun_driver_available: available,
                    note: "Connect needs administrator/root. Doctor does not prove VPN connectivity or driver loadability."
                })?
            );
            ensure!(available, "TUN prerequisites missing");
        }
        Commands::Probe(args) => {
            let s = session(&args)?;
            let info = s.discover(args.domain.as_deref()).await?;
            println!(
                "{}",
                serde_json::json!({"h3c_gatewayinfo": true, "extra_auth_advertised": info.extra_auth,
                "captcha_supported": info.captcha.is_some(), "authenticated": false, "auth_parameters": info.auth_parameters})
            );
        }
        Commands::Authenticate(args) => login(&args, None).await?,
        Commands::Connect(args) => login(&args.login, Some(&args)).await?,
        Commands::CaptchaTest { file } => {
            let bytes = inode_cli::captcha_image::read_file(&file)?;
            match captcha_cnn::Model::load().solve(&bytes) {
                Some((s, c)) => println!("{s}\t{c:.3}"),
                None => println!("<no-4-glyphs>\t0"),
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run(Cli::parse()).await {
        let message: String = format!("{error:#}")
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        eprintln!("Error: {message}");
        std::process::exit(2);
    }
}
