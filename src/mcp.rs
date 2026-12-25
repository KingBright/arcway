use crate::config::{self, Profile};
use crate::ipc::{self, IpcRequest};
use crate::keychain;
use crate::vpn;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SERVER_NAME: &str = "arcway";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

enum WireMode {
    JsonLines,
    ContentLength,
}

pub fn run_stdio_server() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    while let Some((msg, mode)) = read_message(&mut reader)? {
        if let Some(reply) = handle_rpc(&msg) {
            write_message(&mut writer, &reply, mode)?;
        }
    }
    Ok(())
}

fn read_message<R: BufRead>(reader: &mut R) -> Result<Option<(Value, WireMode)>> {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.to_ascii_lowercase().starts_with("content-length:") {
            let len: usize = trimmed
                .split_once(':')
                .map(|(_, v)| v.trim().parse().unwrap_or(0))
                .unwrap_or(0);
            loop {
                let mut hdr = String::new();
                let hn = reader.read_line(&mut hdr)?;
                if hn == 0 || hdr == "\r\n" || hdr == "\n" {
                    break;
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body)?;
            let val: Value = serde_json::from_slice(&body)?;
            return Ok(Some((val, WireMode::ContentLength)));
        }
        let val: Value = serde_json::from_str(trimmed)?;
        return Ok(Some((val, WireMode::JsonLines)));
    }
}

fn write_message<W: Write>(writer: &mut W, payload: &Value, mode: WireMode) -> Result<()> {
    let bytes = serde_json::to_vec(payload)?;
    match mode {
        WireMode::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", bytes.len())?;
            writer.write_all(&bytes)?;
        }
        WireMode::JsonLines => {
            writer.write_all(&bytes)?;
            writer.write_all(b"\n")?;
        }
    }
    writer.flush()?;
    Ok(())
}

fn handle_rpc(msg: &Value) -> Option<Value> {
    let req_id = msg.get("id")?.clone();
    if req_id.is_null() {
        return None;
    }
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => {
            let proto = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }
            })
        }
        "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
        "tools/list" => json!({ "jsonrpc": "2.0", "id": req_id, "result": { "tools": tools_schema() } }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match dispatch_tool(name, &args) {
                Ok(data) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&data).unwrap_or_default() }],
                        "isError": false
                    }
                }),
                Err(err) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("Error: {err}") }],
                        "isError": true
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };
    Some(resp)
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value> {
    match name {
        "status" => tool_status(),
        "list_profiles" => tool_list_profiles(),
        "upsert_profile" => tool_upsert_profile(args),
        "save_credential" => tool_save_credential(args),
        "connect" => tool_connect(args),
        "disconnect" => tool_disconnect(),
        "test_gateway" => tool_test_gateway(args),
        "open_gui" => tool_open_gui(args),
        "get_logs" => tool_get_logs(args),
        _ => bail!("unknown tool: {name}"),
    }
}

fn ensure_service_running(prefer_gui: bool) -> Result<()> {
    if ipc::is_server_alive() {
        return Ok(());
    }
    let app_bundle = PathBuf::from("/Applications/Arcway.app");
    if prefer_gui && app_bundle.exists() {
        let _ = Command::new("/usr/bin/open")
            .args(["-g", "-a", "/Applications/Arcway.app"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else {
        let exe = std::env::current_exe()?;
        let _ = Command::new(exe)
            .arg("--daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if ipc::is_server_alive() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    bail!("Arcway background service did not become ready within 6s")
}

fn tool_status() -> Result<Value> {
    if let Ok(resp) = ipc::send_request(&IpcRequest::Status, Duration::from_secs(3))
        && resp.ok
        && let Some(mut data) = resp.data
    {
        if let Some(obj) = data.as_object_mut() {
            obj.insert("engine".into(), json!("Arcway (pure Rust ARM64)"));
            obj.insert("service_running".into(), json!(true));
        }
        return Ok(data);
    }

    let cfg = config::load_config().unwrap_or_default();
    let active = cfg.resolve_profile(None).ok();
    let socks_port = active.map(|p| p.socks_port).unwrap_or(config::DEFAULT_SOCKS_PORT);
    let http_port = active.map(|p| p.http_port).unwrap_or(config::DEFAULT_HTTP_PORT);
    Ok(json!({
        "engine": "Arcway (pure Rust ARM64)",
        "service_running": false,
        "phase": "disconnected",
        "connected": false,
        "active_profile": cfg.active_profile,
        "socks5_endpoint": format!("127.0.0.1:{socks_port}"),
        "socks5_listening": vpn::port_open(socks_port),
        "http_endpoint": format!("127.0.0.1:{http_port}"),
        "http_listening": vpn::port_open(http_port),
        "config_path": config::config_path().display().to_string(),
    }))
}

fn tool_list_profiles() -> Result<Value> {
    let cfg = config::load_config()?;
    let list: Vec<Value> = cfg
        .profiles
        .iter()
        .map(|p| {
            let has_kc = keychain::has_password(&p.id);
            json!({
                "id": p.id,
                "name": p.name,
                "active": p.id == cfg.active_profile,
                "protocol": p.protocol,
                "server": p.server,
                "port": p.port,
                "username": p.username,
                "remember_password": p.remember_password,
                "auto_connect": p.auto_connect,
                "auto_reconnect": p.auto_reconnect,
                "socks_port": p.socks_port,
                "http_port": p.http_port,
                "cert_pinned": p.cert_sha256.as_ref().is_some_and(|s| !s.is_empty()),
                "has_keychain_password": has_kc,
                "password_ready": has_kc,
                "aliases": p.aliases,
            })
        })
        .collect();
    Ok(json!({
        "config_path": config::config_path().display().to_string(),
        "keychain_service": keychain::KEYCHAIN_SERVICE,
        "active_profile": cfg.active_profile,
        "profiles": list,
    }))
}

fn tool_upsert_profile(args: &Value) -> Result<Value> {
    let mut cfg = config::load_config()?;
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("`id` is required"))?
        .to_owned();
    let existing = cfg.profiles.iter().find(|p| p.id == id).cloned();
    let server = args
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| existing.as_ref().map(|p| p.server.clone()))
        .ok_or_else(|| anyhow::anyhow!("`server` is required for a new profile"))?;
    let port = args
        .get("port")
        .and_then(Value::as_u64)
        .map(|v| v as u16)
        .or_else(|| existing.as_ref().map(|p| p.port))
        .unwrap_or(443);
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| existing.as_ref().map(|p| p.name.clone()))
        .unwrap_or_else(|| format!("{server}:{port}"));
    let username = args
        .get("username")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(ToOwned::to_owned)
        .or_else(|| existing.as_ref().map(|p| p.username.clone()))
        .unwrap_or_default();
    let remember_password = args
        .get("remember_password")
        .and_then(Value::as_bool)
        .or_else(|| existing.as_ref().map(|p| p.remember_password))
        .unwrap_or(true);
    let auto_connect = args
        .get("auto_connect")
        .and_then(Value::as_bool)
        .or_else(|| existing.as_ref().map(|p| p.auto_connect))
        .unwrap_or(false);
    let auto_reconnect = args
        .get("auto_reconnect")
        .and_then(Value::as_bool)
        .or_else(|| existing.as_ref().map(|p| p.auto_reconnect))
        .unwrap_or(true);
    let socks_port = args
        .get("socks_port")
        .and_then(Value::as_u64)
        .map(|v| v as u16)
        .or_else(|| existing.as_ref().map(|p| p.socks_port))
        .unwrap_or(config::DEFAULT_SOCKS_PORT);
    let http_port = args
        .get("http_port")
        .and_then(Value::as_u64)
        .map(|v| v as u16)
        .or_else(|| existing.as_ref().map(|p| p.http_port))
        .unwrap_or(config::DEFAULT_HTTP_PORT);
    let reset_cert = args.get("reset_cert_pin").and_then(Value::as_bool).unwrap_or(false);
    let cert_sha256 = if reset_cert {
        None
    } else if let Some(prev) = &existing
        && prev.server == server
        && prev.port == port
    {
        prev.cert_sha256.clone()
    } else {
        None
    };

    let prof = Profile {
        id: id.clone(),
        name,
        protocol: "easyconnect".to_owned(),
        server,
        port,
        username,
        remember_password,
        auto_connect,
        auto_reconnect,
        socks_port,
        http_port,
        cert_sha256,
        aliases: existing
            .map(|p| p.aliases)
            .unwrap_or_else(|| vec![id.clone()]),
    };
    cfg.upsert_profile(prof.clone());
    if args.get("set_active").and_then(Value::as_bool).unwrap_or(false) {
        cfg.active_profile = id.clone();
    }
    config::save_config(&cfg)?;

    if !remember_password {
        let _ = keychain::delete_password(&id);
    }
    let _ = ipc::send_request(&IpcRequest::ReloadConfig, Duration::from_secs(2));
    Ok(json!({ "saved": true, "profile": prof }))
}

fn tool_save_credential(args: &Value) -> Result<Value> {
    let mut cfg = config::load_config()?;
    let mut prof = cfg
        .resolve_profile(args.get("profile").and_then(Value::as_str))?
        .clone();
    let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
    let remember = args
        .get("remember_password")
        .and_then(Value::as_bool)
        .unwrap_or(!clear);

    if let Some(u) = args.get("username").and_then(Value::as_str)
        && !u.trim().is_empty()
    {
        prof.username = u.trim().to_owned();
    }
    prof.remember_password = remember;

    if clear || !remember {
        keychain::delete_password(&prof.id)?;
    } else {
        let password = args
            .get("password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("`password` is required unless `clear=true`"))?;
        keychain::set_password(&prof.id, password)?;
    }

    cfg.upsert_profile(prof.clone());
    config::save_config(&cfg)?;
    let _ = ipc::send_request(&IpcRequest::ReloadConfig, Duration::from_secs(2));

    Ok(json!({
        "saved": true,
        "profile": prof.id,
        "username": prof.username,
        "remember_password": prof.remember_password,
        "keychain_service": keychain::KEYCHAIN_SERVICE,
        "has_keychain_password": keychain::has_password(&prof.id),
    }))
}

fn tool_connect(args: &Value) -> Result<Value> {
    ensure_service_running(true)?;
    let profile = args
        .get("profile")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let password = args
        .get("password")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let remember = args.get("remember_password").and_then(Value::as_bool);
    let timeout_s = args
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(30)
        .clamp(5, 60);

    let resp = ipc::send_request(
        &IpcRequest::Connect {
            profile,
            password,
            remember,
        },
        Duration::from_secs(timeout_s),
    )?;
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "connect failed".into()));
    }
    Ok(resp.data.unwrap_or_else(|| json!({ "connected": true })))
}

fn tool_disconnect() -> Result<Value> {
    if !ipc::is_server_alive() {
        return Ok(json!({
            "disconnected": true,
            "service_running": false,
        }));
    }
    let resp = ipc::send_request(&IpcRequest::Disconnect, Duration::from_secs(10))?;
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "disconnect failed".into()));
    }
    Ok(resp.data.unwrap_or_else(|| json!({ "disconnected": true })))
}

fn tool_test_gateway(args: &Value) -> Result<Value> {
    let cfg = config::load_config()?;
    let profiles: Vec<Profile> = if let Some(q) = args.get("profile").and_then(Value::as_str) {
        vec![cfg.resolve_profile(Some(q))?.clone()]
    } else {
        cfg.profiles
    };
    let results: Vec<Value> = profiles.iter().map(vpn::probe_gateway).collect();
    Ok(json!({ "results": results }))
}

fn tool_open_gui(args: &Value) -> Result<Value> {
    let profile = args
        .get("profile")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    ensure_service_running(true)?;
    let resp = ipc::send_request(
        &IpcRequest::OpenSettings {
            profile: profile.clone(),
        },
        Duration::from_secs(3),
    )?;
    Ok(json!({
        "launched": resp.ok,
        "app": "/Applications/Arcway.app",
        "profile": profile,
    }))
}

fn tool_get_logs(args: &Value) -> Result<Value> {
    let lines = args.get("lines").and_then(Value::as_u64).unwrap_or(50) as usize;
    if let Ok(resp) = ipc::send_request(&IpcRequest::Logs { lines: Some(lines) }, Duration::from_secs(3))
        && resp.ok
        && let Some(data) = resp.data
    {
        return Ok(data);
    }
    let path = config::log_path();
    let content = std::fs::read_to_string(&path).unwrap_or_default();
    let all: Vec<String> = content.lines().map(ToOwned::to_owned).collect();
    let skip = all.len().saturating_sub(lines.clamp(1, 200));
    Ok(json!({
        "log_path": path.display().to_string(),
        "logs": all[skip..].to_vec(),
    }))
}

fn tools_schema() -> Value {
    json!([
        {
            "name": "status",
            "description": "Check Arcway pure-Rust VPN status, active gateway, virtual IP, authorized routes, SOCKS5/HTTP proxy ports, live memory usage, and recent logs.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "list_profiles",
            "description": "List all configured gateway profiles and macOS Keychain credential readiness (never exposes raw passwords).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "upsert_profile",
            "description": "Create or update a gateway profile (including remember_password, auto_connect, auto_reconnect, SOCKS5/HTTP ports).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Profile ID (e.g. 'default', 'work-vpn')." },
                    "name": { "type": "string" },
                    "server": { "type": "string" },
                    "port": { "type": "integer" },
                    "username": { "type": "string" },
                    "remember_password": { "type": "boolean" },
                    "auto_connect": { "type": "boolean" },
                    "auto_reconnect": { "type": "boolean" },
                    "socks_port": { "type": "integer" },
                    "http_port": { "type": "integer" },
                    "set_active": { "type": "boolean" },
                    "reset_cert_pin": { "type": "boolean" }
                },
                "required": ["id"],
                "additionalProperties": false
            }
        },
        {
            "name": "save_credential",
            "description": "Save or clear a gateway password in macOS Keychain (`arcway`) and toggle the remember_password option.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": { "type": "string", "description": "Profile ID or alias (defaults to active profile)." },
                    "password": { "type": "string", "description": "Password to store securely in macOS Keychain." },
                    "username": { "type": "string", "description": "Optional username update." },
                    "remember_password": { "type": "boolean", "description": "Whether to remember account/password in macOS Keychain (default true)." },
                    "clear": { "type": "boolean", "description": "If true, removes the saved password from Keychain." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "connect",
            "description": "Connect to a VPN gateway via the shared pure-Rust Arcway engine (Proxy-only SOCKS5 + HTTP, never touches TUN or system proxy).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": { "type": "string", "description": "Profile ID or alias (defaults to active profile)." },
                    "password": { "type": "string", "description": "Optional one-time password override (otherwise reads from macOS Keychain)." },
                    "remember_password": { "type": "boolean", "description": "If true and password is provided, saves it to macOS Keychain." },
                    "timeout_seconds": { "type": "integer", "default": 30 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "disconnect",
            "description": "Disconnect the active Arcway VPN session cleanly without touching system proxy or external VPN/TUN routes.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "test_gateway",
            "description": "Probe gateway HTTPS login endpoint directly (no proxy) to check reachability, latency, leaf SHA-256 cert, and auth metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": { "type": "string", "description": "Optional profile ID or alias; if omitted probes all profiles." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "open_gui",
            "description": "Open the ultra-lightweight native macOS AppKit settings/login window of Arcway.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": { "type": "string", "description": "Optional profile ID or alias to select in the window." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "get_logs",
            "description": "Fetch recent redacted Arcway engine logs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "lines": { "type": "integer", "default": 50 }
                },
                "additionalProperties": false
            }
        }
    ])
}
