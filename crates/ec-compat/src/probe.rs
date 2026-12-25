use crate::watch::{endpoint_url, is_sensitive_field};
use crate::xml::{MAX_XML_BYTES, parse_xml};
use crate::{Error, Result};
use reqwest::blocking::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE, SET_COOKIE, USER_AGENT};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 20;
const TUNNEL_PROBE_TIMEOUT_SECONDS: u64 = 10;
const SERVER_RESET_BACKOFF_SECONDS: u64 = 3;

pub fn read_credentials<R: Read>(mut stream: R) -> Result<(Zeroizing<String>, Zeroizing<String>)> {
    let mut payload = Vec::new();
    stream
        .by_ref()
        .take((MAX_CREDENTIAL_BYTES + 1) as u64)
        .read_to_end(&mut payload)?;
    if payload.len() > MAX_CREDENTIAL_BYTES {
        payload.zeroize();
        return Err(Error("credential input exceeds the size limit".into()));
    }
    let text = match String::from_utf8(payload) {
        Ok(text) => Zeroizing::new(text),
        Err(error) => {
            let mut payload = error.into_bytes();
            payload.zeroize();
            return Err(Error("credential input must be UTF-8".into()));
        }
    };
    let lines = text.lines().collect::<Vec<_>>();
    if lines.len() != 2 {
        return Err(Error(
            "credential input must contain exactly username and password lines".into(),
        ));
    }
    if lines[0].is_empty()
        || lines[1].is_empty()
        || lines[0].contains('\0')
        || lines[1].contains('\0')
    {
        return Err(Error("credential input is empty or invalid".into()));
    }
    Ok((
        Zeroizing::new(lines[0].to_owned()),
        Zeroizing::new(lines[1].to_owned()),
    ))
}

#[derive(Default)]
struct Structure {
    fields: BTreeSet<String>,
    paths: BTreeSet<String>,
    attributes: BTreeMap<String, BTreeSet<String>>,
    element_count: usize,
    max_depth: usize,
}

fn walk_structure(
    node: roxmltree::Node<'_, '_>,
    depth: usize,
    parent_path: &str,
    structure: &mut Structure,
) {
    structure.element_count += 1;
    structure.max_depth = structure.max_depth.max(depth);
    let tag = node.tag_name().name();
    let path = format!("{parent_path}/{tag}");
    if !is_sensitive_field(tag) {
        structure.fields.insert(tag.to_owned());
        structure.paths.insert(path.clone());
        let safe_attributes = node
            .attributes()
            .map(|attribute| attribute.name())
            .filter(|name| !is_sensitive_field(name))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        if !safe_attributes.is_empty() {
            structure
                .attributes
                .entry(path.clone())
                .or_default()
                .extend(safe_attributes);
        }
    }
    for child in node.children().filter(roxmltree::Node::is_element) {
        walk_structure(child, depth + 1, &path, structure);
    }
}

pub fn structural_summary(data: &[u8], source: &str) -> Value {
    let Ok(document) = parse_xml(data, source) else {
        return json!({
            "format": "non_xml",
            "body_bytes": data.len(),
        });
    };
    let root = document.root_element();
    let mut structure = Structure::default();
    walk_structure(root, 0, "", &mut structure);
    json!({
        "format": "xml",
        "root": if is_sensitive_field(root.tag_name().name()) {
            "redacted"
        } else {
            root.tag_name().name()
        },
        "body_bytes": data.len(),
        "element_count": structure.element_count,
        "max_depth": structure.max_depth,
        "schema_fields": structure.fields,
        "schema_paths": structure.paths,
        "attribute_keys": structure.attributes,
    })
}

#[derive(Default)]
struct CookieStats {
    count: usize,
    secure_count: usize,
}

fn gateway_request_attempts(method: &reqwest::Method, has_form: bool) -> usize {
    if method == reqwest::Method::GET && !has_form {
        2
    } else {
        1
    }
}

pub struct GatewaySession {
    base_url: String,
    origin_url: Url,
    user_agent: String,
    client: Client,
    jar: Arc<reqwest::cookie::Jar>,
    twfid: Arc<Mutex<Zeroizing<String>>>,
    cookie_stats: Arc<Mutex<CookieStats>>,
}

impl GatewaySession {
    pub fn new(base_url: String, user_agent: String, timeout: u64) -> Result<Self> {
        Self::new_with_pin(base_url, user_agent, timeout, None)
    }

    pub fn new_with_pin(
        base_url: String,
        user_agent: String,
        timeout: u64,
        pin: Option<[u8; 32]>,
    ) -> Result<Self> {
        let parsed = Url::parse(&base_url).map_err(|_| Error("invalid base_url".into()))?;
        if parsed.scheme() != "https" {
            return Err(Error("gateway base URL must use HTTPS".into()));
        }
        if user_agent.is_empty()
            || user_agent.len() > 128
            || !user_agent
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        {
            return Err(Error("gateway user agent has an invalid shape".into()));
        }
        let jar = Arc::new(reqwest::cookie::Jar::default());
        let client = Client::builder()
            .use_preconfigured_tls(crate::trust::tls_config(pin)?)
            .timeout(Duration::from_secs(timeout))
            .connect_timeout(Duration::from_secs(timeout.min(8)))
            .redirect(Policy::none())
            .https_only(true)
            // A VPN bootstrap must not recursively inherit HTTPS_PROXY. This
            // does not bypass a packet-tunnel/default route such as a TUN VPN.
            .no_proxy()
            .cookie_provider(jar.clone())
            .build()
            .map_err(|error| Error(format!("cannot build HTTPS session: {error}")))?;
        Ok(Self {
            base_url,
            origin_url: parsed,
            user_agent,
            client,
            jar,
            twfid: Arc::new(Mutex::new(Zeroizing::new(String::new()))),
            cookie_stats: Arc::new(Mutex::new(CookieStats::default())),
        })
    }

    /// Synchronize an XML-delivered `TwfID` into the HTTPS cookie jar so
    /// subsequent CAPTCHA / secondary-auth requests carry `Cookie: TWFID=...`
    /// even on gateways that omit `Set-Cookie`.
    pub(crate) fn set_twfid(&self, twfid: &str) {
        let trimmed = twfid.trim();
        if trimmed.is_empty()
            || trimmed.len() > 256
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b';' | b',' | b'"'))
        {
            return;
        }
        let cookie = Zeroizing::new(format!("TWFID={trimmed}; Path=/; Secure"));
        self.jar.add_cookie_str(&cookie, &self.origin_url);
        if let Ok(mut guard) = self.twfid.lock() {
            *guard = Zeroizing::new(trimmed.to_owned());
        }
    }

    pub(crate) fn twfid(&self) -> Option<Zeroizing<String>> {
        self.twfid
            .lock()
            .ok()
            .filter(|value| !value.is_empty())
            .map(|value| Zeroizing::new(value.as_str().to_owned()))
    }

    pub(crate) fn fetch_binary(
        &self,
        stage: &'static str,
        path: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let (body, headers, _) = self.request_with_options(
            stage,
            path,
            reqwest::Method::GET,
            None,
            None,
            "image/*,*/*;q=0.1",
            max_bytes,
        )?;
        Ok((body, headers.get("content-type").cloned()))
    }

    pub fn request(
        &self,
        stage: &'static str,
        path: &str,
        method: reqwest::Method,
        form: Option<&BTreeMap<String, String>>,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>, u16)> {
        self.request_with_timeout(stage, path, method, form, None)
    }

    /// Short, non-retrying queries must not hold up tunnel cancellation.
    pub(crate) fn get_once_with_timeout(
        &self,
        stage: &'static str,
        path: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        self.request_with_timeout(stage, path, reqwest::Method::GET, None, Some(timeout))
            .map(|(body, _, _)| body)
    }

    fn request_with_timeout(
        &self,
        stage: &'static str,
        path: &str,
        method: reqwest::Method,
        form: Option<&BTreeMap<String, String>>,
        timeout: Option<Duration>,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>, u16)> {
        self.request_with_options(
            stage,
            path,
            method,
            form,
            timeout,
            "application/xml,text/xml,*/*;q=0.1",
            MAX_XML_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_with_options(
        &self,
        stage: &'static str,
        path: &str,
        method: reqwest::Method,
        form: Option<&BTreeMap<String, String>>,
        timeout: Option<Duration>,
        accept: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>, u16)> {
        let url = endpoint_url(&self.base_url, path)?;
        let attempts = if timeout.is_some() {
            1
        } else {
            gateway_request_attempts(&method, form.is_some())
        };
        let mut response = None;
        for attempt in 0..attempts {
            let mut request = self
                .client
                .request(method.clone(), &url)
                .header(USER_AGENT, &self.user_agent)
                .header(ACCEPT, accept);
            if let Some(timeout) = timeout {
                request = request.timeout(timeout);
            }
            if let Some(form) = form {
                request = request
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .form(form);
            }
            match request.send() {
                Ok(value) => {
                    response = Some(value);
                    break;
                }
                Err(error)
                    if attempt + 1 < attempts && (error.is_timeout() || error.is_connect()) =>
                {
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(error) => {
                    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&error);
                    while let Some(current) = cause {
                        if current
                            .to_string()
                            .contains("gateway certificate pin mismatch")
                        {
                            return Err(Error(
                                "网关证书已变化，连接已停止；请联系管理员核实".into(),
                            ));
                        }
                        cause = current.source();
                    }
                    let kind = if error.is_timeout() {
                        "timeout"
                    } else if error.is_connect() {
                        "connect_or_tls"
                    } else if error.is_request() {
                        "protocol_or_io"
                    } else if error.is_body() {
                        "response_body"
                    } else {
                        "transport"
                    };
                    return Err(Error(format!("gateway {stage} request failed ({kind})")));
                }
            }
        }
        let mut response = response.expect("request loop always returns a response or an error");
        if response.status().is_redirection()
            || response.status().is_client_error()
            || response.status().is_server_error()
        {
            return Err(Error(format!(
                "gateway {stage} returned HTTP {}",
                response.status().as_u16()
            )));
        }
        if response.url().scheme() != "https" {
            return Err(Error(format!(
                "gateway {stage} attempted a non-HTTPS response"
            )));
        }
        {
            let mut stats = self
                .cookie_stats
                .lock()
                .map_err(|_| Error("cookie state unavailable".into()))?;
            for value in response.headers().get_all(SET_COOKIE) {
                if let Ok(value) = value.to_str() {
                    stats.count += 1;
                    if value
                        .split(';')
                        .any(|part| part.trim().eq_ignore_ascii_case("secure"))
                    {
                        stats.secure_count += 1;
                    }
                }
            }
        }
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter(|(name, _)| matches!(name.as_str(), "content-type" | "last-modified"))
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_owned(), value.trim().to_owned()))
            })
            .collect();
        let mut body = Vec::new();
        response
            .by_ref()
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut body)
            .map_err(|_| Error(format!("gateway {stage} response read failed")))?;
        if body.len() > max_bytes {
            return Err(Error(format!(
                "gateway {stage} response exceeds the size limit"
            )));
        }
        Ok((body, headers, status))
    }

    pub fn cookie_summary(&self) -> Value {
        let stats = self.cookie_stats.lock().expect("cookie lock");
        json!({
            "count": stats.count,
            "secure_count": stats.secure_count,
            "session_cookie_present": stats.count > 0,
        })
    }
}
