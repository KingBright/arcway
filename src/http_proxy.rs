use anyhow::{Context, Result, bail};
use ec_compat::engine::netstack::VirtualNetstack;
use ec_compat::engine::policy::RoutePolicy;
use ec_compat::engine::proxy::{NameResolver, resolve_authority};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ACTIVE_CONNECTIONS: usize = 256;

pub struct BoundHttpProxy {
    listener: TcpListener,
    netstack: Arc<VirtualNetstack>,
    resolver: Arc<dyn NameResolver>,
    policy: Arc<RoutePolicy>,
}

impl BoundHttpProxy {
    pub async fn bind(
        bind_addr: SocketAddr,
        netstack: Arc<VirtualNetstack>,
        resolver: Arc<dyn NameResolver>,
        policy: Arc<RoutePolicy>,
    ) -> Result<Self> {
        if !bind_addr.ip().is_loopback() || bind_addr.port() == 0 {
            bail!("HTTP proxy must bind to a non-zero loopback address");
        }
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("cannot bind HTTP proxy on {bind_addr}"))?;
        Ok(Self {
            listener,
            netstack,
            resolver,
            policy,
        })
    }

    pub async fn serve(self) -> Result<()> {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    while tasks.try_join_next().is_some() {}
                    if tasks.len() >= MAX_ACTIVE_CONNECTIONS {
                        continue;
                    }
                    let netstack = Arc::clone(&self.netstack);
                    let resolver = Arc::clone(&self.resolver);
                    let policy = Arc::clone(&self.policy);
                    tasks.spawn(async move {
                        let _ = handle_client(stream, netstack, resolver, policy).await;
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
}

async fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    loop {
        let n = tokio::time::timeout(HEADER_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow::anyhow!("HTTP proxy header read timed out"))??;
        if n == 0 {
            bail!("client closed before sending HTTP headers");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((buf, pos + 4));
        }
        if buf.len() > MAX_HEADER_BYTES {
            bail!("HTTP proxy headers exceed 32 KiB limit");
        }
    }
}

async fn handle_client(
    mut client: TcpStream,
    netstack: Arc<VirtualNetstack>,
    resolver: Arc<dyn NameResolver>,
    policy: Arc<RoutePolicy>,
) -> Result<()> {
    let (buf, head_end) = read_http_head(&mut client).await?;
    let head_str = std::str::from_utf8(&buf[..head_end])?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let remote = match resolve_authority(target, Some(443), resolver.as_ref()).await {
            Ok(addr) => addr,
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        if let std::net::IpAddr::V4(v4) = remote.ip()
            && !policy.allows_ipv4(v4)
        {
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
        let mut upstream = match netstack.connect_tcp(remote).await {
            Ok(s) => s,
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if head_end < buf.len() {
            upstream.write_all(&buf[head_end..]).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP proxy request: e.g. `GET http://host:port/path HTTP/1.1`
    let (authority, path_and_query) = if let Ok(url) = Url::parse(target) {
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("missing host in HTTP proxy target"))?;
        let port = url.port_or_known_default().unwrap_or(80);
        let mut pq = url.path().to_owned();
        if let Some(q) = url.query() {
            pq.push('?');
            pq.push_str(q);
        }
        (format!("{host}:{port}"), pq)
    } else {
        // Relative URI with Host header
        let mut host_hdr = None;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("host")
            {
                host_hdr = Some(v.trim().to_owned());
                break;
            }
        }
        let host = host_hdr.ok_or_else(|| anyhow::anyhow!("missing Host header"))?;
        (host, target.to_owned())
    };

    let remote = match resolve_authority(&authority, Some(80), resolver.as_ref()).await {
        Ok(addr) => addr,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    if let std::net::IpAddr::V4(v4) = remote.ip()
        && !policy.allows_ipv4(v4)
    {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let mut upstream = match netstack.connect_tcp(remote).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let mut rewritten = String::with_capacity(head_end);
    rewritten.push_str(method);
    rewritten.push(' ');
    rewritten.push_str(&path_and_query);
    rewritten.push(' ');
    rewritten.push_str(version);
    rewritten.push_str("\r\n");
    for line in head_str.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, _)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("\r\n");

    upstream.write_all(rewritten.as_bytes()).await?;
    if head_end < buf.len() {
        upstream.write_all(&buf[head_end..]).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}
