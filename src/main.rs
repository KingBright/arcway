mod config;
mod http_proxy;
mod ipc;
mod keychain;
mod mcp;
#[cfg(target_os = "macos")]
mod ui_macos;
mod vpn;

use anyhow::{Result, bail};
use ipc::{IpcRequest, NoopUiNotifier};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    let is_explicit_migrate = args.get(1).map(String::as_str) == Some("cli")
        && args.get(2).map(String::as_str) == Some("migrate");
    if !is_explicit_migrate && !config::config_path().exists() {
        let _ = config::migrate_local_configs(false);
    }

    match args.get(1).map(String::as_str) {
        Some("--mcp-server") => mcp::run_stdio_server(),
        Some("--daemon") => run_daemon(),
        Some("cli") => run_cli(&args[2..]),
        Some("--help" | "-h") => {
            print_usage();
            Ok(())
        }
        Some("--version" | "-V") => {
            println!("arcway {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--gui") | None => {
            #[cfg(target_os = "macos")]
            {
                run_gui()
            }
            #[cfg(not(target_os = "macos"))]
            {
                run_daemon()
            }
        }
        Some(other) => {
            if other.starts_with("-psn_") {
                #[cfg(target_os = "macos")]
                {
                    return run_gui();
                }
            }
            bail!("unknown argument '{other}'. Run with --help for usage.")
        }
    }
}

fn print_usage() {
    println!(
        "Arcway {} — Ultra-lightweight pure-Rust EasyConnect-compatible client\n\n\
         USAGE:\n  \
           arcway                         Launch native macOS menu bar UI\n  \
           arcway --daemon                Run headless VPN daemon + IPC server\n  \
           arcway --mcp-server            Run stdio MCP JSON-RPC 2.0 server\n  \
           arcway cli <cmd>               CLI commands:\n    \
             status                       Show live connection & memory status\n    \
             profiles                     List configured gateways\n    \
             migrate [--overwrite]        Migrate existing EasyConnect / EZ4Connect configs\n    \
             connect [--profile ID] [--foreground] [--socks-port N] [--http-port N]\n    \
             disconnect                   Disconnect active VPN session\n    \
             save-credential --profile ID [--username U] [--stdin | --clear]\n    \
             test-gateway [--profile ID]  Probe gateway HTTPS endpoint directly\n    \
             open-gui [--profile ID]      Open native Settings/Login window\n    \
             shutdown                     Stop running Arcway instance",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(target_os = "macos")]
fn run_gui() -> Result<()> {
    if ipc::is_server_alive() {
        let _ = ipc::send_request(
            &IpcRequest::OpenSettings { profile: None },
            Duration::from_secs(2),
        );
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let vpn = Arc::new(vpn::VpnManager::new(rt.handle().clone()));
    vpn.log(format!(
        "Arcway {} 启动（纯 Rust ARM64 原生 AppKit 菜单栏模式）",
        env!("CARGO_PKG_VERSION")
    ));

    let ui_signal = Arc::new(ui_macos::UiBridge::new());
    let _ipc_handle = rt.block_on(ipc::start_ipc_server(
        Arc::clone(&vpn),
        Arc::clone(&ui_signal) as Arc<dyn ipc::UiNotifier>,
    ))?;

    if let Ok(cfg) = config::load_config()
        && let Ok(prof) = cfg.resolve_profile(None)
        && prof.auto_connect
        && keychain::has_password(&prof.id)
    {
        let vpn_c = Arc::clone(&vpn);
        let ui_c = Arc::clone(&ui_signal);
        let pid = prof.id.clone();
        std::thread::spawn(move || {
            let _ = vpn_c.connect(Some(&pid), None, None);
            ui_c.request_refresh_direct();
        });
    }

    ui_macos::run_macos_menubar(Arc::clone(&vpn), ui_signal)?;
    vpn.disconnect();
    let _ = std::fs::remove_file(config::socket_path());
    Ok(())
}

fn run_daemon() -> Result<()> {
    if ipc::is_server_alive() {
        eprintln!("arcway daemon/app is already running.");
        return Ok(());
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let vpn = Arc::new(vpn::VpnManager::new(rt.handle().clone()));
    vpn.log(format!(
        "Arcway {} 后台守护模式启动（纯 Rust ARM64）",
        env!("CARGO_PKG_VERSION")
    ));

    rt.block_on(async {
        let _ipc = ipc::start_ipc_server(Arc::clone(&vpn), Arc::new(NoopUiNotifier)).await?;
        if let Ok(cfg) = config::load_config()
            && let Ok(prof) = cfg.resolve_profile(None)
            && prof.auto_connect
            && keychain::has_password(&prof.id)
        {
            let vpn_c = Arc::clone(&vpn);
            let pid = prof.id.clone();
            tokio::task::spawn_blocking(move || {
                let _ = vpn_c.connect(Some(&pid), None, None);
            });
        }
        tokio::signal::ctrl_c().await?;
        let vpn_d = Arc::clone(&vpn);
        let _ = tokio::task::spawn_blocking(move || vpn_d.disconnect()).await;
        let _ = std::fs::remove_file(config::socket_path());
        Ok::<(), anyhow::Error>(())
    })
}

fn flag_value(args: &[String], key: &str) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        if a == key {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = a.strip_prefix(&format!("{key}=")) {
            return Some(v.to_owned());
        }
    }
    None
}

fn has_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

fn run_cli(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    match sub {
        "status" => {
            if let Ok(resp) = ipc::send_request(&IpcRequest::Status, Duration::from_secs(3))
                && resp.ok
                && let Some(data) = resp.data
            {
                println!("{}", serde_json::to_string_pretty(&data)?);
                return Ok(());
            }
            let cfg = config::load_config()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "service_running": false,
                    "active_profile": cfg.active_profile,
                    "socks5_1080_listening": vpn::port_open(1080),
                    "http_1081_listening": vpn::port_open(1081),
                }))?
            );
            Ok(())
        }
        "profiles" => {
            let cfg = config::load_config()?;
            let out: Vec<_> = cfg
                .profiles
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "id": p.id,
                        "name": p.name,
                        "active": p.id == cfg.active_profile,
                        "server": p.server,
                        "port": p.port,
                        "username": p.username,
                        "remember_password": p.remember_password,
                        "auto_connect": p.auto_connect,
                        "auto_reconnect": p.auto_reconnect,
                        "socks_port": p.socks_port,
                        "http_port": p.http_port,
                        "has_keychain_password": keychain::has_password(&p.id),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        "migrate" => {
            let overwrite = has_flag(rest, "--overwrite");
            let report = config::migrate_local_configs(overwrite)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        "save-credential" => {
            let mut cfg = config::load_config()?;
            let profile_arg = flag_value(rest, "--profile");
            let mut prof = cfg.resolve_profile(profile_arg.as_deref())?.clone();
            if let Some(u) = flag_value(rest, "--username") {
                prof.username = u;
            }
            if has_flag(rest, "--clear") {
                prof.remember_password = false;
                keychain::delete_password(&prof.id)?;
            } else if has_flag(rest, "--stdin") {
                let mut pw = String::new();
                std::io::stdin().read_to_string(&mut pw)?;
                let pw = Zeroizing::new(pw.trim_end_matches(&['\r', '\n'][..]).to_owned());
                keychain::set_password(&prof.id, pw.as_str())?;
                prof.remember_password = true;
            } else {
                bail!("pass --stdin (read password from stdin) or --clear");
            }
            cfg.upsert_profile(prof.clone());
            config::save_config(&cfg)?;
            let _ = ipc::send_request(&IpcRequest::ReloadConfig, Duration::from_secs(2));
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "saved": true,
                    "profile": prof.id,
                    "remember_password": prof.remember_password,
                    "has_keychain_password": keychain::has_password(&prof.id),
                }))?
            );
            Ok(())
        }
        "connect" => {
            let profile = flag_value(rest, "--profile");
            if has_flag(rest, "--foreground") {
                let mut cfg = config::load_config()?;
                let mut prof = cfg.resolve_profile(profile.as_deref())?.clone();
                if let Some(sp) = flag_value(rest, "--socks-port").and_then(|s| s.parse::<u16>().ok())
                {
                    prof.socks_port = sp;
                }
                if let Some(hp) = flag_value(rest, "--http-port").and_then(|s| s.parse::<u16>().ok())
                {
                    prof.http_port = hp;
                }
                let orig = cfg.profiles.iter().find(|p| p.id == prof.id).cloned();
                let overridden = orig
                    .as_ref()
                    .is_some_and(|o| o.socks_port != prof.socks_port || o.http_port != prof.http_port);
                if overridden {
                    cfg.upsert_profile(prof.clone());
                    config::save_config(&cfg)?;
                }

                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()?;
                let vpn = Arc::new(vpn::VpnManager::new(rt.handle().clone()));
                let st = vpn.connect(Some(&prof.id), None, None);
                if overridden
                    && let Some(orig_prof) = orig
                {
                    let mut cfg2 = config::load_config()?;
                    cfg2.upsert_profile(orig_prof);
                    let _ = config::save_config(&cfg2);
                }
                let status = st?;
                println!("{}", serde_json::to_string_pretty(&status)?);
                rt.block_on(async {
                    let _ = tokio::signal::ctrl_c().await;
                });
                vpn.disconnect();
                return Ok(());
            }

            let resp = ipc::send_request(
                &IpcRequest::Connect {
                    profile,
                    password: None,
                    remember: None,
                },
                Duration::from_secs(35),
            )?;
            if !resp.ok {
                bail!("{}", resp.error.unwrap_or_else(|| "connect failed".into()));
            }
            println!("{}", serde_json::to_string_pretty(&resp.data)?);
            Ok(())
        }
        "disconnect" => {
            let resp = ipc::send_request(&IpcRequest::Disconnect, Duration::from_secs(10))?;
            println!("{}", serde_json::to_string_pretty(&resp.data)?);
            Ok(())
        }
        "test-gateway" => {
            let cfg = config::load_config()?;
            let profile = flag_value(rest, "--profile");
            let profiles = if let Some(q) = profile {
                vec![cfg.resolve_profile(Some(&q))?.clone()]
            } else {
                cfg.profiles
            };
            let results: Vec<_> = profiles.iter().map(vpn::probe_gateway).collect();
            println!("{}", serde_json::to_string_pretty(&results)?);
            Ok(())
        }
        "open-gui" => {
            let profile = flag_value(rest, "--profile");
            let resp = ipc::send_request(&IpcRequest::OpenSettings { profile }, Duration::from_secs(3))?;
            println!("{}", serde_json::to_string_pretty(&resp.data)?);
            Ok(())
        }
        "shutdown" => {
            let resp = ipc::send_request(&IpcRequest::Shutdown, Duration::from_secs(5))?;
            println!("{}", serde_json::to_string_pretty(&resp.data)?);
            Ok(())
        }
        _ => bail!("unknown cli subcommand '{sub}'"),
    }
}
