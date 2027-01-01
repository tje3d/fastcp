mod client;
mod proto;
mod raw;
mod server;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::process::exit;

fn usage() -> ! {
    eprintln!(
        "fastcp - UDP-over-fake-TCP/ICMP tunnel (Rust)\n\
         \n\
         Server:\n  fastcp server [--mode tcp|icmp|both] [--dev auto|IFACE] --key SECRET [--port 8080] [--target 127.0.0.1:8443] [--stats]\n\
         \n\
         Client:\n  fastcp client [--mode tcp|icmp] [--dev auto|IFACE] --key SECRET --remote 203.0.113.10:8080 [--local 127.0.0.1:18444] [--sport N] [--stats]\n\
         \n\
         Modes:\n\
         server --mode tcp   fake TCP on --port (default)\n\
         server --mode icmp  ICMP echo request/reply (no port)\n\
         server --mode both  fake TCP on --port + ICMP in the same server process (ICMP has no port)\n\
         client --mode tcp|icmp (default tcp); one client process uses exactly one transport.\n\
         For client --mode icmp, --remote accepts an IPv4 address or IPv4:port (port is ignored).\n\
         \n\
         Client config file: if a file named fastcp.conf exists next to the fastcp executable,\n\
         client mode reads it first (CLI flags override). Format (one per line, # comments):\n\
           key = SECRET\n  mode = tcp|icmp\n  remote = 203.0.113.10:8080\n  dev = auto\n  local = 127.0.0.1:18444\n  sport = 24680\n  stats = true\n\
         \n\
         --dev defaults to \"auto\": on Linux/macOS the interface routed to the server is used\n\
         (server: default-route interface); on Windows the first adapter with a default gateway.\n\
         Linux/macOS also accept an interface name (eth0/en5) or a local IPv4 address; Windows\n\
         accepts an adapter description/name substring (e.g. \"Ethernet\", \"Wi-Fi\", \"Realtek\").\n\
         \n\
         Both sides need CAP_NET_RAW/root (Administrator on Windows). On Linux, add\n\
         iptables -I INPUT -p tcp --dport PORT -j DROP on the server (and --sport PORT on a Linux\n\
         client) so the kernel does not RST the fake TCP flow. For ICMP mode add\n\
         iptables -I INPUT -p icmp --icmp-type echo-request -j DROP on the server (echo-request\n\
         matches the server's inbound direction) so the kernel does not reply itself.\n\
         Windows uses embedded WinDivert 2.2.2 (auto-extracted, no Npcap/installer needed; Windows\n\
         TCP RSTs and matching ICMP packets are handled by WinDivert automatically). The exe\n\
         carries a requireAdministrator manifest (UAC prompt on launch); launching it with no\n\
         arguments uses client mode when fastcp.conf sits next to it."
    );
    exit(2);
}

fn parse_server_mode(s: &str) -> server::ServerMode {
    match s.to_ascii_lowercase().as_str() {
        "tcp" => server::ServerMode::Tcp,
        "icmp" => server::ServerMode::Icmp,
        "both" => server::ServerMode::Both,
        _ => {
            eprintln!("invalid --mode for server: {} (expected tcp, icmp, or both)", s);
            exit(2);
        }
    }
}

fn parse_client_mode(s: &str) -> client::ClientMode {
    match s.to_ascii_lowercase().as_str() {
        "tcp" => client::ClientMode::Tcp,
        "icmp" => client::ClientMode::Icmp,
        "both" => {
            eprintln!("client --mode supports only tcp or icmp (one client process uses one transport)");
            exit(2);
        }
        _ => {
            eprintln!("invalid --mode for client: {} (expected tcp or icmp)", s);
            exit(2);
        }
    }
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
    mode: &mut Option<client::ClientMode>,
    dev: &mut Option<String>,
    remote: &mut Option<String>,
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
            "mode" | "transport" | "proto" => *mode = Some(parse_client_mode(&value)),
            "dev" | "device" | "iface" => *dev = Some(value),
            "remote" | "server" => *remote = Some(value),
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
    let mut mode_arg: Option<String> = None;
    let mut client_mode: Option<client::ClientMode> = None;
    let mut dev: Option<String> = None;
    let mut remote: Option<String> = None;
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
                    parse_client_config(
                        &cfg_path,
                        &mut key,
                        &mut client_mode,
                        &mut dev,
                        &mut remote,
                        &mut local,
                        &mut sport,
                        &mut stats,
                    );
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
            "--mode" => mode_arg = Some(need("--mode")),
            "--dev" => dev = Some(need("--dev")),
            "--remote" => remote = Some(need("--remote")),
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
            let server_mode = match mode_arg.as_deref() {
                Some(v) => parse_server_mode(v),
                None => server::ServerMode::Tcp,
            };
            if server_mode == server::ServerMode::Icmp && port.is_some() {
                println!("[fastcp server] note: --port is ignored in icmp mode (ICMP has no ports)");
            }
            let cfg = server::ServerCfg {
                mode: server_mode,
                port: port.unwrap_or(8080),
                target: target.unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8443)),
                key,
                dev,
                stats,
            };
            server::run(cfg)
        }
        "client" => {
            if let Some(v) = mode_arg.as_deref() {
                client_mode = Some(parse_client_mode(v));
            }
            let client_mode = client_mode.unwrap_or(client::ClientMode::Tcp);
            let remote_raw = remote.unwrap_or_else(|| {
                eprintln!("--remote is required for client");
                exit(2);
            });
            let remote = match client_mode {
                client::ClientMode::Tcp => match remote_raw.parse::<SocketAddrV4>() {
                    Ok(a) => a,
                    Err(_) => {
                        eprintln!("invalid --remote: {} (expected IPv4:port for tcp mode)", remote_raw);
                        exit(2);
                    }
                },
                client::ClientMode::Icmp => {
                    if let Ok(ip) = remote_raw.parse::<Ipv4Addr>() {
                        SocketAddrV4::new(ip, 0)
                    } else if let Ok(a) = remote_raw.parse::<SocketAddrV4>() {
                        if a.port() != 0 {
                            println!(
                                "[fastcp client] note: icmp mode has no ports; ignoring remote port {}",
                                a.port()
                            );
                        }
                        SocketAddrV4::new(*a.ip(), 0)
                    } else {
                        eprintln!("invalid --remote: {} (expected IPv4 or IPv4:port for icmp mode)", remote_raw);
                        exit(2);
                    }
                }
            };
            let cfg = client::ClientCfg {
                mode: client_mode,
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
