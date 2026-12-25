use crate::config;
use crate::vpn::VpnManager;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::UnixListener;
use zeroize::Zeroizing;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Connect {
        profile: Option<String>,
        password: Option<String>,
        remember: Option<bool>,
    },
    Disconnect,
    Logs {
        lines: Option<usize>,
    },
    OpenSettings {
        profile: Option<String>,
    },
    ReloadConfig,
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub trait UiNotifier: Send + Sync + 'static {
    fn request_open_settings(&self, profile: Option<String>);
    fn request_refresh(&self);
    fn request_shutdown(&self);
}

pub struct NoopUiNotifier;
impl UiNotifier for NoopUiNotifier {
    fn request_open_settings(&self, _profile: Option<String>) {}
    fn request_refresh(&self) {}
    fn request_shutdown(&self) {}
}

pub fn send_request(req: &IpcRequest, timeout: Duration) -> Result<IpcResponse> {
    let sock = config::socket_path();
    let mut stream = StdUnixStream::connect(&sock)
        .with_context(|| format!("cannot connect to {}", sock.display()))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let line = serde_json::to_string(req)? + "\n";
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line)?;
    if n == 0 {
        bail!("IPC server closed connection without reply");
    }
    let resp: IpcResponse = serde_json::from_str(resp_line.trim())?;
    Ok(resp)
}

pub fn is_server_alive() -> bool {
    matches!(
        send_request(&IpcRequest::Ping, Duration::from_millis(500)),
        Ok(r) if r.ok
    )
}

pub async fn start_ipc_server(
    vpn: Arc<VpnManager>,
    ui: Arc<dyn UiNotifier>,
) -> Result<tokio::task::JoinHandle<()>> {
    let sock = config::socket_path();
    if let Some(parent) = sock.parent() {
        config::ensure_private_dir(parent)?;
    }
    if sock.exists() {
        if is_server_alive() {
            bail!(
                "another arcway instance is already running at {}",
                sock.display()
            );
        }
        let _ = std::fs::remove_file(&sock);
    }

    let listener =
        UnixListener::bind(&sock).with_context(|| format!("bind IPC socket {}", sock.display()))?;
    let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let vpn = Arc::clone(&vpn);
            let ui = Arc::clone(&ui);
            tokio::spawn(async move {
                let (reader_half, mut writer_half) = stream.into_split();
                let mut reader = TokioBufReader::new(reader_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let resp = match serde_json::from_str::<IpcRequest>(line.trim()) {
                    Ok(req) => handle_ipc(req, vpn, ui).await,
                    Err(e) => IpcResponse {
                        ok: false,
                        data: None,
                        error: Some(format!("invalid IPC request: {e}")),
                    },
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = writer_half.write_all(out.as_bytes()).await;
                    let _ = writer_half.flush().await;
                }
            });
        }
    });
    Ok(handle)
}

async fn handle_ipc(
    req: IpcRequest,
    vpn: Arc<VpnManager>,
    ui: Arc<dyn UiNotifier>,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse {
            ok: true,
            data: Some(json!({ "pong": true, "pid": std::process::id() })),
            error: None,
        },
        IpcRequest::Status => IpcResponse {
            ok: true,
            data: serde_json::to_value(vpn.status()).ok(),
            error: None,
        },
        IpcRequest::Connect {
            profile,
            password,
            remember,
        } => {
            let pw = password.map(Zeroizing::new);
            let ui_after = Arc::clone(&ui);
            let res = tokio::task::spawn_blocking(move || {
                vpn.connect(profile.as_deref(), pw, remember)
            })
            .await;
            ui_after.request_refresh();
            match res {
                Ok(Ok(status)) => IpcResponse {
                    ok: true,
                    data: serde_json::to_value(status).ok(),
                    error: None,
                },
                Ok(Err(e)) => IpcResponse {
                    ok: false,
                    data: None,
                    error: Some(e.to_string()),
                },
                Err(e) => IpcResponse {
                    ok: false,
                    data: None,
                    error: Some(format!("connect task failed: {e}")),
                },
            }
        }
        IpcRequest::Disconnect => {
            let ui_after = Arc::clone(&ui);
            let res = tokio::task::spawn_blocking(move || vpn.disconnect()).await;
            ui_after.request_refresh();
            match res {
                Ok(status) => IpcResponse {
                    ok: true,
                    data: serde_json::to_value(status).ok(),
                    error: None,
                },
                Err(e) => IpcResponse {
                    ok: false,
                    data: None,
                    error: Some(e.to_string()),
                },
            }
        }
        IpcRequest::Logs { lines } => IpcResponse {
            ok: true,
            data: Some(json!({ "logs": vpn.logs(lines.unwrap_or(50)) })),
            error: None,
        },
        IpcRequest::OpenSettings { profile } => {
            ui.request_open_settings(profile);
            IpcResponse {
                ok: true,
                data: Some(json!({ "opened": true })),
                error: None,
            }
        }
        IpcRequest::ReloadConfig => {
            ui.request_refresh();
            IpcResponse {
                ok: true,
                data: Some(json!({ "reloaded": true })),
                error: None,
            }
        }
        IpcRequest::Shutdown => {
            let vpn_c = Arc::clone(&vpn);
            let _ = tokio::task::spawn_blocking(move || vpn_c.disconnect()).await;
            ui.request_shutdown();
            let _ = std::fs::remove_file(config::socket_path());
            IpcResponse {
                ok: true,
                data: Some(json!({ "shutting_down": true })),
                error: None,
            }
        }
    }
}
