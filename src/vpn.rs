use crate::config::{self, AppConfig, Profile};
use crate::http_proxy::BoundHttpProxy;
use crate::keychain;
use anyhow::{Result, bail};
use ec_compat::engine::dns::VpnDnsResolver;
use ec_compat::engine::netstack::VirtualNetstack;
use ec_compat::engine::policy::RoutePolicy;
use ec_compat::engine::proxy::{NameResolver, ResolveFuture, SystemDnsResolver, is_synthetic_fake_ipv4};
use ec_compat::engine::session::AuthenticatedEngineSession;
use ec_compat::engine::socks::SocksServer;
use ec_compat::modern::parse_sha256_pin;
use ec_compat::probe::GatewaySession;
use ec_compat::session_status::SessionStatus;
use ec_compat::trust::fetch_certificate_sha256;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

const MAX_LOG_LINES: usize = 200;
const TUNNEL_MTU: usize = 1400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnPhase {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VpnStatus {
    pub phase: VpnPhase,
    pub connected: bool,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    pub server: Option<String>,
    pub username: Option<String>,
    pub assigned_ip: Option<String>,
    pub vpn_dns_servers: Vec<String>,
    pub authorized_routes: usize,
    pub socks5_endpoint: String,
    pub socks5_listening: bool,
    pub http_endpoint: String,
    pub http_listening: bool,
    pub last_error: Option<String>,
    pub connected_since_unix: Option<u64>,
    pub pid: u32,
    pub rss_mb: f64,
    pub log_tail: Vec<String>,
}

struct ActiveRuntime {
    profile: Profile,
    assigned_ip: Ipv4Addr,
    vpn_dns: Vec<Ipv4Addr>,
    authorized_routes: usize,
    connected_since: u64,
    session: Arc<Mutex<Option<AuthenticatedEngineSession>>>,
    netstack: Arc<VirtualNetstack>,
    socks_task: JoinHandle<()>,
    http_task: JoinHandle<()>,
    monitor_task: JoinHandle<()>,
}

struct InnerState {
    phase: VpnPhase,
    profile_id: Option<String>,
    profile_name: Option<String>,
    server: Option<String>,
    username: Option<String>,
    socks_port: u16,
    http_port: u16,
    last_error: Option<String>,
    active: Option<ActiveRuntime>,
    /// In-memory-only password cache for auto-reconnect during an active session.
    /// Cleared immediately on manual disconnect.
    session_password: Option<Zeroizing<String>>,
    logs: VecDeque<String>,
    manual_disconnect: bool,
}

pub struct VpnManager {
    inner: Arc<Mutex<InnerState>>,
    rt: tokio::runtime::Handle,
}

impl VpnManager {
    pub fn new(rt: tokio::runtime::Handle) -> Self {
        let (socks_port, http_port) = config::load_config()
            .ok()
            .and_then(|c| c.resolve_profile(None).ok().map(|p| (p.socks_port, p.http_port)))
            .unwrap_or((config::DEFAULT_SOCKS_PORT, config::DEFAULT_HTTP_PORT));
        Self {
            inner: Arc::new(Mutex::new(InnerState {
                phase: VpnPhase::Disconnected,
                profile_id: None,
                profile_name: None,
                server: None,
                username: None,
                socks_port,
                http_port,
                last_error: None,
                active: None,
                session_password: None,
                logs: VecDeque::with_capacity(MAX_LOG_LINES),
                manual_disconnect: false,
            })),
            rt,
        }
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        Self::push_log(&self.inner, msg.as_ref());
    }

    fn push_log(inner: &Arc<Mutex<InnerState>>, msg: &str) {
        let ts = now_hms();
        let line = format!("[{ts}] {msg}");
        if let Ok(mut guard) = inner.lock() {
            if guard.logs.len() >= MAX_LOG_LINES {
                guard.logs.pop_front();
            }
            guard.logs.push_back(line.clone());
        }
        let path = config::log_path();
        if let Some(parent) = path.parent() {
            let _ = config::ensure_private_dir(parent);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{line}");
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }

    pub fn logs(&self, limit: usize) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let n = limit.clamp(1, MAX_LOG_LINES);
        let skip = guard.logs.len().saturating_sub(n);
        guard.logs.iter().skip(skip).cloned().collect()
    }

    pub fn status(&self) -> VpnStatus {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (assigned_ip, vpn_dns, authorized_routes, since, socks_port, http_port, healthy) =
            if let Some(act) = &guard.active {
                (
                    Some(act.assigned_ip.to_string()),
                    act.vpn_dns.iter().map(ToString::to_string).collect(),
                    act.authorized_routes,
                    Some(act.connected_since),
                    act.profile.socks_port,
                    act.profile.http_port,
                    act.netstack.is_healthy(),
                )
            } else {
                (None, Vec::new(), 0, None, guard.socks_port, guard.http_port, false)
            };
        let socks_up = port_open(socks_port);
        let http_up = port_open(http_port);
        let connected = guard.phase == VpnPhase::Connected && healthy && socks_up;
        let skip = guard.logs.len().saturating_sub(20);
        let log_tail = guard.logs.iter().skip(skip).cloned().collect();
        VpnStatus {
            phase: guard.phase,
            connected,
            profile_id: guard.profile_id.clone(),
            profile_name: guard.profile_name.clone(),
            server: guard.server.clone(),
            username: guard.username.clone(),
            assigned_ip,
            vpn_dns_servers: vpn_dns,
            authorized_routes,
            socks5_endpoint: format!("127.0.0.1:{socks_port}"),
            socks5_listening: socks_up,
            http_endpoint: format!("127.0.0.1:{http_port}"),
            http_listening: http_up,
            last_error: guard.last_error.clone(),
            connected_since_unix: since,
            pid: std::process::id(),
            rss_mb: self_rss_mb(),
            log_tail,
        }
    }

    pub fn disconnect(&self) -> VpnStatus {
        let prev = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.manual_disconnect = true;
            guard.session_password = None;
            guard.phase = VpnPhase::Disconnected;
            guard.last_error = None;
            guard.active.take()
        };
        if let Some(act) = prev {
            Self::push_log(&self.inner, &format!("正在断开 {} ...", act.profile.display_label()));
            act.monitor_task.abort();
            act.socks_task.abort();
            act.http_task.abort();
            drop(act.netstack);
            if let Ok(mut s_guard) = act.session.lock()
                && let Some(session) = s_guard.take()
            {
                let _ = std::thread::spawn(move || {
                    let _ = session.logout_with_timeout(Duration::from_secs(2));
                })
                .join();
            }
            Self::push_log(&self.inner, "已断开 VPN 连接");
        }
        self.status()
    }

    pub fn connect(
        self: &Arc<Self>,
        profile_query: Option<&str>,
        password_override: Option<Zeroizing<String>>,
        remember_override: Option<bool>,
    ) -> Result<VpnStatus> {
        let mut cfg = config::load_config()?;
        let mut profile = cfg.resolve_profile(profile_query)?.clone();

        if profile.server.trim().is_empty() {
            bail!("profile '{}' has empty server address", profile.id);
        }
        if profile.username.trim().is_empty() {
            bail!("profile '{}' has empty username", profile.id);
        }

        let (password, pw_source) = if let Some(pw) = password_override.filter(|p| !p.is_empty()) {
            let should_remember = remember_override.unwrap_or(profile.remember_password);
            if should_remember {
                keychain::set_password(&profile.id, pw.as_str())?;
                profile.remember_password = true;
                cfg.upsert_profile(profile.clone());
                let _ = config::save_config(&cfg);
            }
            (pw, "provided")
        } else if let Some(pw) = keychain::get_password(&profile.id) {
            (pw, "keychain")
        } else {
            bail!(
                "未找到配置 '{}' 的密码。请先保存密码到 macOS 钥匙串或在界面输入密码并勾选“记住账号密码”。",
                profile.id
            );
        };

        // Disconnect any previous session cleanly before establishing the new one.
        self.disconnect();

        // Check port availability so we give a clear error instead of a cryptic bind failure.
        if port_open(profile.socks_port) {
            bail!(
                "本地 SOCKS5 端口 127.0.0.1:{} 已被占用（可能仍有旧版 EZ4Connect/zju-connect 在运行），请先停止旧客户端。",
                profile.socks_port
            );
        }
        if port_open(profile.http_port) {
            bail!(
                "本地 HTTP 端口 127.0.0.1:{} 已被占用，请先释放端口或更换端口。",
                profile.http_port
            );
        }

        // Update active profile in config
        cfg.active_profile = profile.id.clone();
        let _ = config::save_config(&cfg);

        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.manual_disconnect = false;
            guard.phase = VpnPhase::Connecting;
            guard.profile_id = Some(profile.id.clone());
            guard.profile_name = Some(profile.name.clone());
            guard.server = Some(format!("{}:{}", profile.server, profile.port));
            guard.username = Some(profile.username.clone());
            guard.socks_port = profile.socks_port;
            guard.http_port = profile.http_port;
            guard.last_error = None;
            guard.session_password = Some(password.clone());
        }

        Self::push_log(
            &self.inner,
            &format!(
                "正在连接 {} (账号: {}, 凭据来源: {}) ...",
                profile.gateway_url(),
                profile.username,
                pw_source
            ),
        );

        match self.establish_once(&mut cfg, &mut profile, &password) {
            Ok(runtime) => {
                let ip = runtime.assigned_ip;
                let dns_list = runtime.vpn_dns.clone();
                {
                    let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.phase = VpnPhase::Connected;
                    guard.last_error = None;
                    guard.active = Some(runtime);
                }
                Self::push_log(
                    &self.inner,
                    &format!(
                        "VPN 连接成功！分配 IP: {}, DNS: {:?}, SOCKS5: 127.0.0.1:{}, HTTP: 127.0.0.1:{}",
                        ip, dns_list, profile.socks_port, profile.http_port
                    ),
                );
                Ok(self.status())
            }
            Err(err) => {
                let msg = err.to_string();
                {
                    let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.phase = VpnPhase::Error;
                    guard.last_error = Some(msg.clone());
                    guard.active = None;
                    guard.session_password = None;
                }
                Self::push_log(&self.inner, &format!("连接失败: {msg}"));
                Err(err)
            }
        }
    }

    fn establish_once(
        self: &Arc<Self>,
        cfg: &mut AppConfig,
        profile: &mut Profile,
        password: &Zeroizing<String>,
    ) -> Result<ActiveRuntime> {
        let gateway_url = profile.gateway_url();

        // TOFU certificate leaf SHA-256 pinning (handles self-signed & expired corporate certs safely).
        let pin = if let Some(existing) = profile.cert_sha256.as_deref().filter(|s| !s.is_empty()) {
            existing.to_owned()
        } else {
            Self::push_log(&self.inner, &format!("首次连接，正在获取网关证书指纹: {gateway_url}"));
            let sha = fetch_certificate_sha256(&gateway_url)
                .map_err(|e| anyhow::anyhow!("获取网关证书指纹失败: {e}"))?;
            profile.cert_sha256 = Some(sha.clone());
            cfg.upsert_profile(profile.clone());
            let _ = config::save_config(cfg);
            Self::push_log(&self.inner, &format!("已固定网关证书指纹: {}...", &sha[..16.min(sha.len())]));
            sha
        };

        let ec_cfg = build_ec_compat_config(&gateway_url, Some(&pin));

        // Authenticate + establish Sangfor L3VPN data plane on a blocking OS thread
        // (ec-compat uses reqwest::blocking internally).
        let username = profile.username.clone();
        let pw_clone = password.clone();
        let (session, data_plane, resource_xml) = std::thread::spawn(move || -> Result<_> {
            let session = AuthenticatedEngineSession::authenticate(&ec_cfg, &username, pw_clone.as_str())
                .map_err(|e| anyhow::anyhow!("网关认证失败: {e}"))?;
            let resource_xml = session.resource_xml().ok();
            let data_plane = session
                .establish_data_plane_without_legacy_timq()
                .map_err(|e| anyhow::anyhow!("建立 L3VPN 隧道失败: {e}"))?;
            Ok((session, data_plane, resource_xml))
        })
        .join()
        .map_err(|_| anyhow::anyhow!("VPN auth thread panicked"))??;

        let assigned_ip = data_plane.assigned_address();
        let vpn_dns = session.dns_servers();
        let (route_policy, authorized_routes) = resource_xml
            .as_deref()
            .and_then(|bytes| RoutePolicy::from_rclist_xml(bytes))
            .unwrap_or_else(|| (RoutePolicy::allow_all(), 0));
        if authorized_routes > 0 {
            Self::push_log(
                &self.inner,
                &format!("已加载网关授权资源规则 {authorized_routes} 条（自动防护非授权流量）"),
            );
        }

        // Enter Tokio runtime to spin up userspace smoltcp stack + SOCKS5 + HTTP proxy.
        let rt = self.rt.clone();
        let socks_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), profile.socks_port);
        let http_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), profile.http_port);

        let (netstack, socks_task, http_task) = rt.block_on(async move {
            let netstack = Arc::new(
                VirtualNetstack::start(data_plane, TUNNEL_MTU)
                    .map_err(|e| anyhow::anyhow!("启动用户态协议栈失败: {e}"))?,
            );
            let policy = Arc::new(route_policy);
            let resolver: Arc<dyn NameResolver> = Arc::new(SmartVpnResolver::new(
                Arc::clone(&netstack),
                vpn_dns.clone(),
            ));

            let socks = SocksServer::new(
                socks_addr,
                Arc::clone(&netstack),
                Arc::clone(&resolver),
                Arc::clone(&policy),
            )
            .map_err(|e| anyhow::anyhow!("创建 SOCKS5 代理失败: {e}"))?
            .bind()
            .await
            .map_err(|e| anyhow::anyhow!("绑定 SOCKS5 {socks_addr} 失败: {e}"))?;

            let http = BoundHttpProxy::bind(
                http_addr,
                Arc::clone(&netstack),
                Arc::clone(&resolver),
                Arc::clone(&policy),
            )
            .await?;

            let socks_task = tokio::spawn(async move {
                let _ = socks.serve().await;
            });
            let http_task = tokio::spawn(async move {
                let _ = http.serve().await;
            });

            Ok::<_, anyhow::Error>((netstack, socks_task, http_task))
        })?;

        let session_arc = Arc::new(Mutex::new(Some(session)));

        // Health monitor + automatic reconnect loop
        let mgr_weak = Arc::downgrade(self);
        let netstack_watch = Arc::clone(&netstack);
        let session_watch = Arc::clone(&session_arc);
        let profile_id = profile.id.clone();
        let auto_reconnect = profile.auto_reconnect;
        let monitor_task = self.rt.spawn(async move {
            let mut ticks: u64 = 0;
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                ticks = ticks.saturating_add(1);
                let Some(mgr) = mgr_weak.upgrade() else {
                    break;
                };
                let net_ok = netstack_watch.is_healthy();
                let sess_ended = if net_ok {
                    // Periodic HTTPS /por/update_session.csp keepalive every 60s (12 * 5s)
                    if ticks.is_multiple_of(12) {
                        let sess_ref = Arc::clone(&session_watch);
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Ok(guard) = sess_ref.lock()
                                && let Some(s) = guard.as_ref()
                            {
                                let _ = s.update_session_keepalive();
                            }
                        })
                        .await;
                    }
                    // Lightweight portal session status check every 30s (6 * 5s)
                    if ticks.is_multiple_of(6) {
                        let sess_ref = Arc::clone(&session_watch);
                        tokio::task::spawn_blocking(move || {
                            let guard = sess_ref.lock().ok()?;
                            let s = guard.as_ref()?;
                            match s.session_status() {
                                Ok(SessionStatus::Ended(reason)) => Some(format!("{reason:?}")),
                                _ => None,
                            }
                        })
                        .await
                        .ok()
                        .flatten()
                    } else {
                        None
                    }
                } else {
                    Some("data plane closed".to_owned())
                };

                if let Some(reason) = sess_ended {
                    let (manual, cached_pw) = {
                        let guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                        (guard.manual_disconnect, guard.session_password.clone())
                    };
                    if manual {
                        break;
                    }
                    VpnManager::push_log(&mgr.inner, &format!("检测到连接断开 ({reason})"));
                    if !auto_reconnect {
                        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                        guard.phase = VpnPhase::Error;
                        guard.last_error = Some(format!("连接已断开: {reason}"));
                        break;
                    }
                    {
                        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                        guard.phase = VpnPhase::Reconnecting;
                        guard.last_error = Some(format!("连接中断，正在重连 ({reason})"));
                    }
                    let delays = [3u64, 5, 10, 20, 30];
                    for (idx, delay) in delays.iter().enumerate() {
                        tokio::time::sleep(Duration::from_secs(*delay)).await;
                        let manual_now = mgr
                            .inner
                            .lock()
                            .map(|g| g.manual_disconnect)
                            .unwrap_or(true);
                        if manual_now {
                            return;
                        }
                        VpnManager::push_log(
                            &mgr.inner,
                            &format!("正在执行第 {} 次自动重连 ...", idx + 1),
                        );
                        let mgr_c = Arc::clone(&mgr);
                        let pid = profile_id.clone();
                        let pw = cached_pw.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            mgr_c.connect(Some(&pid), pw, Some(false))
                        })
                        .await;
                        if matches!(res, Ok(Ok(_))) {
                            return;
                        }
                    }
                    break;
                }
            }
        });

        let connected_since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(ActiveRuntime {
            profile: profile.clone(),
            assigned_ip,
            vpn_dns: session_arc
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(AuthenticatedEngineSession::dns_servers))
                .unwrap_or_default(),
            authorized_routes,
            connected_since,
            session: session_arc,
            netstack,
            socks_task,
            http_task,
            monitor_task,
        })
    }
}

pub fn build_ec_compat_config(gateway: &str, pin: Option<&str>) -> Value {
    json!({
        "base_url": gateway.trim_end_matches('/'),
        "timeout_seconds": 15,
        "user_agent": "EasyConnect_mac",
        "endpoints": {
            "discovery": "/por/login_auth.csp?apiversion=1",
            "password_config": "/public/psw_config?apiversion=1",
            "password_login": "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "session_config": "/por/conf.csp?apiversion=1",
            "resource_list": "/por/rclist.csp?apiversion=1",
            "logout": "/por/logout.csp?apiversion=1"
        },
        "tls": { "leaf_sha256": pin },
        "proxy": {
            "auto_resources": true,
            "route_domains": [],
            "route_ipv4_cidrs": [],
            "vpn_dns_servers": []
        },
        "tunnel": { "mtu": TUNNEL_MTU }
    })
}

/// Resolves names using VPN DNS first (when provided by gateway), falling back to
/// system DNS (ignoring 198.18.0.0/15 sing-box fake-IPs) and finally direct UDP DNS.
struct SmartVpnResolver {
    vpn_dns: Option<VpnDnsResolver>,
    system: SystemDnsResolver,
}

impl SmartVpnResolver {
    fn new(netstack: Arc<VirtualNetstack>, servers: Vec<Ipv4Addr>) -> Self {
        let vpn_dns = if servers.is_empty() {
            None
        } else {
            VpnDnsResolver::new(netstack, servers, Duration::from_secs(4)).ok()
        };
        Self {
            vpn_dns,
            system: SystemDnsResolver,
        }
    }
}

impl NameResolver for SmartVpnResolver {
    fn resolve_ipv4<'a>(&'a self, host: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            if let Some(vpn_dns) = &self.vpn_dns
                && let Ok(ip) = vpn_dns.resolve_ipv4(host).await
            {
                return Ok(ip);
            }
            if let Ok(ip) = self.system.resolve_ipv4(host).await {
                return Ok(ip);
            }
            // Fallback: direct UDP A-record query to public resolver (bypasses sing-box fake-IP).
            if let Ok(ip) = direct_udp_dns_a(host, SocketAddr::from(([223, 5, 5, 5], 53))).await {
                return Ok(ip);
            }
            Err(ec_compat::Error(format!("cannot resolve host '{host}'")))
        })
    }
}

async fn direct_udp_dns_a(host: &str, server: SocketAddr) -> Result<Ipv4Addr> {
    let mut query = Vec::with_capacity(64);
    let txid: u16 = 0x42a1;
    query.extend_from_slice(&txid.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid dns label");
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(&query, server).await?;
    let mut resp = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut resp))
        .await
        .map_err(|_| anyhow::anyhow!("direct DNS timeout"))??;
    if n < 12 || u16::from_be_bytes([resp[0], resp[1]]) != txid {
        bail!("invalid DNS reply");
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(&resp[..n], pos)?;
        pos = pos.checked_add(4).filter(|&p| p <= n).ok_or_else(|| anyhow::anyhow!("eof"))?;
    }
    for _ in 0..ancount {
        pos = skip_dns_name(&resp[..n], pos)?;
        if pos + 10 > n {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > n {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]);
            if !ip.is_unspecified() && !is_synthetic_fake_ipv4(ip) {
                return Ok(ip);
            }
        }
        pos += rdlen;
    }
    bail!("no A record found")
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0;
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 2 > buf.len() {
                bail!("truncated pointer");
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 64 {
            bail!("dns name too long");
        }
    }
    bail!("unterminated dns name")
}

pub fn probe_gateway(profile: &Profile) -> Value {
    let base_url = profile.gateway_url();
    let t0 = Instant::now();
    let sha = match fetch_certificate_sha256(&base_url) {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "profile": profile.id,
                "url": format!("{base_url}/por/login_auth.csp"),
                "reachable": false,
                "latency_ms": t0.elapsed().as_millis() as u64,
                "error": e.to_string(),
            });
        }
    };
    let pin = match parse_sha256_pin(&sha) {
        Ok(p) => p,
        Err(e) => {
            return json!({
                "profile": profile.id,
                "url": format!("{base_url}/por/login_auth.csp"),
                "reachable": false,
                "latency_ms": t0.elapsed().as_millis() as u64,
                "error": e.to_string(),
            });
        }
    };
    let session = match GatewaySession::new_with_pin(
        base_url.clone(),
        "EasyConnect_mac".to_owned(),
        8,
        Some(pin),
    ) {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "profile": profile.id,
                "url": format!("{base_url}/por/login_auth.csp"),
                "reachable": false,
                "latency_ms": t0.elapsed().as_millis() as u64,
                "error": e.to_string(),
            });
        }
    };
    match session.request(
        "discovery",
        "/por/login_auth.csp?apiversion=1",
        reqwest::Method::GET,
        None,
    ) {
        Ok((body, _, status)) => {
            let mut auth = serde_json::Map::new();
            if let Ok(text) = std::str::from_utf8(&body)
                && let Ok(doc) = roxmltree::Document::parse(text)
            {
                for tag in [
                    "ErrorCode",
                    "Message",
                    "StartAuth",
                    "RndImg",
                    "Anonymous",
                    "enablesavepwd",
                    "VPNVERSION",
                ] {
                    if let Some(el) = doc.descendants().find(|n| n.has_tag_name(tag))
                        && let Some(t) = el.text()
                    {
                        auth.insert(tag.to_owned(), Value::String(t.trim().to_owned()));
                    }
                }
            }
            json!({
                "profile": profile.id,
                "url": format!("{base_url}/por/login_auth.csp"),
                "reachable": true,
                "http_status": status,
                "latency_ms": t0.elapsed().as_millis() as u64,
                "cert_sha256": sha,
                "sangfor_auth": Value::Object(auth),
            })
        }
        Err(e) => json!({
            "profile": profile.id,
            "url": format!("{base_url}/por/login_auth.csp"),
            "reachable": false,
            "latency_ms": t0.elapsed().as_millis() as u64,
            "cert_sha256": sha,
            "error": e.to_string(),
        }),
    }
}

pub fn port_open(port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

pub fn self_rss_mb() -> f64 {
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct ProcTaskInfo {
            pti_virtual_size: u64,
            pti_resident_size: u64,
            pti_total_user: u64,
            pti_total_system: u64,
            pti_threads_user: u64,
            pti_threads_system: u64,
            pti_policy: i32,
            pti_faults: i32,
            pti_pageins: i32,
            pti_cow_faults: i32,
            pti_messages_sent: i32,
            pti_messages_received: i32,
            pti_syscalls_mach: i32,
            pti_syscalls_unix: i32,
            pti_csw: i32,
            pti_threadnum: i32,
            pti_numrunning: i32,
            pti_priority: i32,
        }
        unsafe extern "C" {
            fn proc_pidinfo(
                pid: libc::c_int,
                flavor: libc::c_int,
                arg: u64,
                buffer: *mut libc::c_void,
                buffersize: libc::c_int,
            ) -> libc::c_int;
        }
        const PROC_PIDTASKINFO: libc::c_int = 4;
        let mut info = std::mem::MaybeUninit::<ProcTaskInfo>::zeroed();
        let ret = unsafe {
            proc_pidinfo(
                std::process::id() as libc::c_int,
                PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast(),
                std::mem::size_of::<ProcTaskInfo>() as libc::c_int,
            )
        };
        if ret == std::mem::size_of::<ProcTaskInfo>() as libc::c_int {
            let info = unsafe { info.assume_init() };
            return (info.pti_resident_size as f64) / (1024.0 * 1024.0);
        }
    }
    0.0
}

fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // CST (+08:00) local clock display without pulling in chrono/time crate
    let local = (secs + 8 * 3600) % 86400;
    let h = local / 3600;
    let m = (local % 3600) / 60;
    let s = local % 60;
    format!("{h:02}:{m:02}:{s:02}")
}
