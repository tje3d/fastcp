mod client;
mod proto;
mod raw;
mod server;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::exit;

fn usage() -> ! {
    eprintln!(
        "fastcp - UDP-over-fake-TCP tunnel (Rust)\n\
         \n\
         Server:\n  fastcp server [--dev auto|IFACE] --key SECRET [--port 8080] [--target 127.0.0.1:8443] [--stats]\n\
         \n\
         Client:\n  fastcp client [--dev auto|IFACE] --key SECRET --remote 203.0.113.10:8080 [--local 127.0.0.1:18444] [--sport N] [--stats]\n\
         \n\
         Client config file: if a file named fastcp.conf exists next to the fastcp executable,\n\
         client mode reads it first (CLI flags override). Format (one per line, # comments):\n\
           key = SECRET\n  remote = 203.0.113.10:8080\n  dev = auto\n  local = 127.0.0.1:18444\n  sport = 24680\n  stats = true\n\
         \n\
         --dev defaults to \"auto\": on Linux/macOS the interface routed to the server is used\n\
         (server: default-route interface); on Windows the first adapter with a default gateway.\n\
         Linux/macOS also accept an interface name (eth0/en5) or a local IPv4 address; Windows\n\
         accepts an adapter description/name substring (e.g. \"Ethernet\", \"Wi-Fi\", \"Realtek\").\n\
         \n\
         Both sides need CAP_NET_RAW/root (Administrator on Windows). On Linux, add\n\
         iptables -I INPUT -p tcp --dport PORT -j DROP on the server (and --sport PORT on a Linux\n\
         client) so the kernel does not RST the fake TCP flow.\n\
         Windows uses embedded WinDivert 2.2.2 (auto-extracted, no Npcap/installer needed; Windows\n\
         TCP RSTs are dropped by WinDivert automatically). The exe carries a requireAdministrator\n\
         manifest (UAC prompt on launch); launching it with no arguments uses client mode when\n\
         fastcp.conf sits next to it."
    );
    exit(2);
}

fn parse_v4(s: &str, what: &str) -> SocketAddrV4 {
    match s.parse::<SocketAddrV4>() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("invalid {}: {} (expected IPv4:port)", what, s);
            exit(2);
        }
    }
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

fn parse_client_config(
    path: &Path,
    key: &mut Option<String>,
    dev: &mut Option<String>,
    remote: &mut Option<SocketAddrV4>,
    local: &mut Option<SocketAddrV4>,
    sport: &mut Option<u16>,
    stats: &mut bool,
) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read config {}: {}", path.display(), e);
        exit(2);
    });
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let (name, value) = if let Some(x) = line.split_once('=') {
            x
        } else if let Some(x) = line.split_once(':') {
            x
        } else {
            eprintln!("{}:{}: expected key = value", path.display(), idx + 1);
            exit(2);
        };
        let name = name.trim().to_ascii_lowercase();
        let value = unquote(value);
        match name.as_str() {
            "key" | "psk" | "secret" => *key = Some(value),
            "dev" | "device" | "iface" => *dev = Some(value),
            "remote" | "server" => *remote = Some(parse_v4(&value, "remote in fastcp.conf")),
            "local" | "listen" => *local = Some(parse_v4(&value, "local in fastcp.conf")),
            "sport" => {
                *sport = Some(value.parse().unwrap_or_else(|_| {
                    eprintln!("{}:{}: invalid sport: {}", path.display(), idx + 1, value);
                    exit(2);
                }));
            }
            "stats" => {
                *stats = match value.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => true,
                    "0" | "false" | "no" | "off" => false,
                    _ => {
                        eprintln!("{}:{}: invalid stats value: {}", path.display(), idx + 1, value);
                        exit(2);
                    }
                };
            }
            other => {
                eprintln!("{}:{}: unknown client config key: {}", path.display(), idx + 1, other);
                exit(2);
            }
        }
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        // Bare launch (double-click): behave as `fastcp client` when fastcp.conf sits next to
        // the executable; otherwise show usage.
        let has_conf = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("fastcp.conf").is_file()))
            .unwrap_or(false);
        if has_conf {
            args.push("client".to_string());
        } else {
            usage();
        }
    }
    if args[0] == "-h" || args[0] == "--help" {
        usage();
    }
    let mode = args[0].as_str();
    let mut key: Option<String> = None;
    let mut dev: Option<String> = None;
    let mut remote: Option<SocketAddrV4> = None;
    let mut local: Option<SocketAddrV4> = None;
    let mut target: Option<SocketAddrV4> = None;
    let mut port: Option<u16> = None;
    let mut sport: Option<u16> = None;
    let mut stats = false;

    // Client mode: read config next to the executable (fastcp.conf) if present.
    // CLI arguments are parsed afterwards and override config values.
    if mode == "client" {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let cfg_path = dir.join("fastcp.conf");
                if cfg_path.is_file() {
                    println!("[fastcp client] loaded config {}", cfg_path.display());
                    parse_client_config(&cfg_path, &mut key, &mut dev, &mut remote, &mut local, &mut sport, &mut stats);
                }
            }
        }
    }

    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        let mut need = |name: &str| -> String {
            i += 1;
            if i >= args.len() {
                eprintln!("missing value for {}", name);
                exit(2);
            }
            args[i].clone()
        };
        match a {
            "--key" | "-k" => key = Some(need("--key")),
            "--dev" => dev = Some(need("--dev")),
            "--remote" => remote = Some(parse_v4(&need("--remote"), "--remote")),
            "--local" => local = Some(parse_v4(&need("--local"), "--local")),
            "--target" => target = Some(parse_v4(&need("--target"), "--target")),
            "--port" => {
                let v = need("--port");
                port = Some(v.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --port: {}", v);
                    exit(2);
                }));
            }
            "--sport" => {
                let v = need("--sport");
                sport = Some(v.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --sport: {}", v);
                    exit(2);
                }));
            }
            "--stats" => stats = true,
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument: {}", other);
                usage();
            }
        }
        i += 1;
    }
    let key = key.unwrap_or_else(|| {
        eprintln!("--key is required");
        exit(2);
    });
    let dev = dev.unwrap_or_else(|| "auto".to_string());

    let res = match mode {
        "server" => {
            let cfg = server::ServerCfg {
                port: port.unwrap_or(8080),
                target: target.unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8443)),
                key,
                dev,
                stats,
            };
            server::run(cfg)
        }
        "client" => {
            let remote = remote.unwrap_or_else(|| {
                eprintln!("--remote is required for client");
                exit(2);
            });
            let cfg = client::ClientCfg {
                remote,
                local: local.unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 18444)),
                key,
                dev,
                sport,
                stats,
            };
            client::run(cfg)
        }
        other => {
            eprintln!("unknown mode: {} (expected server or client)", other);
            usage();
        }
    };
    if let Err(e) = res {
        eprintln!("fastcp error: {}", e);
        exit(1);
    }
}
