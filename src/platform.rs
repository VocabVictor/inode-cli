use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
use std::{
    net::{IpAddr, Ipv4Addr},
    process::Command,
};

pub const MAX_ROUTES: usize = 128;

const RESERVED_NETWORKS: [&str; 4] = ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"];

pub fn validate_assigned_address(address: Ipv4Addr) -> Result<()> {
    ensure!(
        RESERVED_NETWORKS
            .iter()
            .all(|network| !network.parse::<Ipv4Net>().unwrap().contains(&address)),
        "Invalid assigned tunnel IPv4 address: {address}"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Platform {
    Linux,
    Windows,
    Macos,
}

pub fn current() -> Result<Platform> {
    match std::env::consts::OS {
        "linux" => Ok(Platform::Linux),
        "windows" => Ok(Platform::Windows),
        "macos" => Ok(Platform::Macos),
        _ => anyhow::bail!("Unsupported operating system"),
    }
}

/// Hashes of the architecture-specific DLLs in the official Wintun 0.14.1 archive.
pub fn wintun_path() -> Result<std::path::PathBuf> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let expected = match std::env::consts::ARCH {
        "x86_64" => "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
        "aarch64" => "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
        "x86" => "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
        "arm" => "daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9",
        _ => anyhow::bail!("Unsupported Wintun architecture"),
    };
    let path = std::env::current_exe()?
        .parent()
        .context("Executable directory missing")?
        .join("wintun.dll");
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .context("Place official Wintun 0.14.1 beside inode.exe")?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 1024 * 1024 && format!("{:x}", Sha256::digest(&bytes)) == expected,
        "Wintun DLL integrity or architecture check failed"
    );
    Ok(path)
}

pub fn validate_routes(routes: &[Ipv4Net], gateways: &[IpAddr]) -> Result<()> {
    ensure!(routes.len() <= MAX_ROUTES, "Too many VPN routes");
    for route in routes {
        ensure!(
            route.prefix_len() != 0,
            "Default route is not supported; choose internal CIDRs using --route"
        );
        ensure!(
            route.addr() == route.network(),
            "Route must be a network address: {route}"
        );
        ensure!(
            RESERVED_NETWORKS.iter().all(|network| {
                let reserved: Ipv4Net = network.parse().unwrap();
                !reserved.contains(&route.network()) && !route.contains(&reserved.network())
            }),
            "Route {route} overlaps reserved IPv4 space"
        );
        ensure!(
            !gateways.iter().any(|ip| match ip.to_canonical() {
                IpAddr::V4(ip) => route.contains(&ip),
                _ => false,
            }),
            "Route {route} would capture the VPN gateway or proxy"
        );
    }
    Ok(())
}

/// Automatically advertised routes must stay within non-public VPN address space.
/// Public destinations can still be explicitly authorized with --route.
pub fn validate_advertised_route(route: Ipv4Net) -> Result<()> {
    let allowed = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
    ];
    ensure!(
        allowed.iter().any(|network| {
            let network: Ipv4Net = network.parse().unwrap();
            network.contains(&route.network()) && network.contains(&route.broadcast())
        }),
        "Gateway route {route} requires explicit authorization with --route"
    );
    Ok(())
}

pub fn route_command(platform: Platform, add: bool, network: Ipv4Net, name: &str) -> Vec<String> {
    let op = if add { "add" } else { "delete" };
    match platform {
        Platform::Linux => vec![
            "ip".into(),
            "route".into(),
            op.into(),
            network.to_string(),
            "dev".into(),
            name.into(),
        ],
        Platform::Windows => vec![
            "netsh.exe".into(),
            "interface".into(),
            "ipv4".into(),
            op.into(),
            "route".into(),
            format!("prefix={network}"),
            format!("interface={name}"),
            "store=active".into(),
        ],
        Platform::Macos => vec![
            "/sbin/route".into(),
            "-n".into(),
            op.into(),
            "-net".into(),
            network.to_string(),
            "-interface".into(),
            name.into(),
        ],
    }
}

pub trait Executor {
    fn execute(&mut self, args: &[String]) -> Result<()>;
}
pub struct SystemExecutor;
impl Executor for SystemExecutor {
    fn execute(&mut self, args: &[String]) -> Result<()> {
        let program = system_route_tool(&args[0])?;
        let output = Command::new(program)
            .args(&args[1..])
            .output()
            .context("Unable to run route tool")?;
        ensure!(
            output.status.success(),
            "Route command failed; check administrator privileges or existing route conflicts"
        );
        Ok(())
    }
}

fn system_route_tool(name: &str) -> Result<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    if name == "ip" {
        return ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
            .into_iter()
            .map(std::path::PathBuf::from)
            .find(|path| path.is_file())
            .context("Trusted system ip command not found");
    }
    #[cfg(target_os = "windows")]
    if name == "netsh.exe" {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buffer = [0u16; 32768];
        let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        ensure!(
            len != 0 && len < buffer.len(),
            "Cannot locate Windows system directory"
        );
        return Ok(
            std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len]))
                .join("netsh.exe"),
        );
    }
    ensure!(name == "/sbin/route", "Unsupported route command");
    Ok(name.into())
}

pub struct Routes<E: Executor> {
    platform: Platform,
    name: String,
    added: Vec<Ipv4Net>,
    executor: E,
}
impl<E: Executor> Routes<E> {
    pub fn install(
        platform: Platform,
        name: &str,
        networks: &[Ipv4Net],
        executor: E,
    ) -> Result<Self> {
        let mut routes = Self {
            platform,
            name: name.into(),
            added: Vec::new(),
            executor,
        };
        for &network in networks {
            if routes.added.contains(&network) {
                continue;
            }
            routes
                .executor
                .execute(&route_command(platform, true, network, name))?;
            routes.added.push(network);
        }
        Ok(routes)
    }
}
impl<E: Executor> Drop for Routes<E> {
    fn drop(&mut self) {
        for &network in self.added.iter().rev() {
            if self
                .executor
                .execute(&route_command(self.platform, false, network, &self.name))
                .is_err()
            {
                eprintln!(
                    "Warning: failed removing route {network} on {}; inspect it manually",
                    self.name
                );
            }
        }
    }
}
