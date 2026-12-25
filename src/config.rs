use crate::keychain;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const DEFAULT_SOCKS_PORT: u16 = 1080;
pub const DEFAULT_HTTP_PORT: u16 = 1081;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub server: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default = "default_true")]
    pub remember_password: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

fn default_protocol() -> String {
    "easyconnect".to_owned()
}
fn default_port() -> u16 {
    443
}
fn default_true() -> bool {
    true
}
fn default_socks_port() -> u16 {
    DEFAULT_SOCKS_PORT
}
fn default_http_port() -> u16 {
    DEFAULT_HTTP_PORT
}

impl Profile {
    pub fn gateway_url(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.server)
        } else {
            format!("https://{}:{}", self.server, self.port)
        }
    }

    pub fn display_label(&self) -> String {
        format!("{} ({}:{})", self.name, self.server, self.port)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub active_profile: String,
    #[serde(default)]
    pub profiles: Vec<Profile>,
}

fn default_version() -> u32 {
    1
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: 1,
            active_profile: "default".to_owned(),
            profiles: Vec::new(),
        }
    }
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn app_data_dir() -> PathBuf {
    home_dir().join("Library/Application Support/arcway")
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("profiles.json")
}

pub fn socket_path() -> PathBuf {
    app_data_dir().join("control.sock")
}

pub fn log_path() -> PathBuf {
    app_data_dir().join("arcway.log")
}

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

pub fn load_config() -> Result<AppConfig> {
    let path = config_path();
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let data = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let mut cfg: AppConfig =
        serde_json::from_str(&data).with_context(|| format!("parsing {}", path.display()))?;
    if cfg.active_profile.is_empty()
        && let Some(first) = cfg.profiles.first()
    {
        cfg.active_profile = first.id.clone();
    }
    Ok(cfg)
}

pub fn save_config(cfg: &AppConfig) -> Result<()> {
    let dir = app_data_dir();
    ensure_private_dir(&dir)?;
    let path = config_path();
    let tmp = dir.join(".profiles.json.tmp");
    let json = serde_json::to_string_pretty(cfg)? + "\n";
    fs::write(&tmp, json.as_bytes())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &path)?;
    Ok(())
}

impl AppConfig {
    pub fn resolve_profile(&self, query: Option<&str>) -> Result<&Profile> {
        let q = query.map(str::trim).filter(|s| !s.is_empty());
        let Some(q) = q else {
            return self
                .profiles
                .iter()
                .find(|p| p.id == self.active_profile)
                .or_else(|| self.profiles.first())
                .ok_or_else(|| anyhow::anyhow!("no profiles configured"));
        };
        let q_low = q.to_ascii_lowercase();
        if let Some(p) = self.profiles.iter().find(|p| p.id == q) {
            return Ok(p);
        }
        if let Some(p) = self.profiles.iter().find(|p| {
            p.id.eq_ignore_ascii_case(q)
                || p.name.eq_ignore_ascii_case(q)
                || p.aliases.iter().any(|a| a.eq_ignore_ascii_case(q))
        }) {
            return Ok(p);
        }
        if let Some(p) = self
            .profiles
            .iter()
            .find(|p| p.server.to_ascii_lowercase().contains(&q_low))
        {
            return Ok(p);
        }
        let ids: Vec<&str> = self.profiles.iter().map(|p| p.id.as_str()).collect();
        bail!("unknown profile '{q}'. available: {}", ids.join(", "))
    }

    pub fn upsert_profile(&mut self, profile: Profile) {
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile;
        } else {
            self.profiles.push(profile);
        }
        if self.active_profile.is_empty()
            && let Some(first) = self.profiles.first()
        {
            self.active_profile = first.id.clone();
        }
    }

    pub fn remove_profile(&mut self, id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        if self.active_profile == id {
            self.active_profile = self
                .profiles
                .first()
                .map(|p| p.id.clone())
                .unwrap_or_default();
        }
        self.profiles.len() < before
    }
}

#[derive(Debug, Default, Serialize)]
pub struct MigrationReport {
    pub migrated_profiles: Vec<String>,
    pub migrated_passwords: Vec<String>,
    pub sources_checked: Vec<String>,
}

fn parse_simple_ini(path: &Path) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return sections;
    };
    let mut current = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current = sec.trim().to_owned();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            sections
                .entry(current.clone())
                .or_default()
                .insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    sections
}

fn unquote_ini(v: &str) -> &str {
    let s = v.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_ini_profile(id: &str, path: &Path) -> Option<(Profile, Option<Zeroizing<String>>)> {
    let ini = parse_simple_ini(path);
    let zju = ini.get("ZJUConnect")?;
    let server = unquote_ini(zju.get("ServerAddress")?).to_owned();
    if server.is_empty() {
        return None;
    }
    let port = zju
        .get("ServerPort")
        .and_then(|v| unquote_ini(v).parse::<u16>().ok())
        .unwrap_or(443);
    let socks_port = zju
        .get("SOCKS5Port")
        .and_then(|v| unquote_ini(v).parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_SOCKS_PORT);
    let http_port = zju
        .get("HTTPPort")
        .and_then(|v| unquote_ini(v).parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_HTTP_PORT);
    let cred = ini.get("Credential");
    let username = cred
        .and_then(|c| c.get("Username"))
        .map(|s| unquote_ini(s).to_owned())
        .unwrap_or_default();
    let password = cred
        .and_then(|c| c.get("Password"))
        .map(|s| unquote_ini(s))
        .filter(|s| !s.is_empty())
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);

    let name = if id == "default" {
        format!("{server}:{port}")
    } else {
        id.to_owned()
    };
    let mut aliases = vec![id.to_owned(), server.clone()];
    if id == "default" {
        aliases.push("primary".to_owned());
    }
    aliases.sort();
    aliases.dedup();

    let profile = Profile {
        id: id.to_owned(),
        name,
        protocol: "easyconnect".to_owned(),
        server,
        port,
        username,
        remember_password: true,
        auto_connect: false,
        auto_reconnect: true,
        socks_port,
        http_port,
        cert_sha256: None,
        aliases,
    };
    Some((profile, password))
}

/// Migrate gateways & credentials from earlier Arcway/easyconnect-rs configs,
/// EZ4Connect INI files, or official EasyConnect macOS settings into Arcway + macOS Keychain.
pub fn migrate_local_configs(overwrite_existing: bool) -> Result<MigrationReport> {
    let mut cfg = load_config()?;
    let mut report = MigrationReport::default();

    // 1. Migrate from earlier `easyconnect-rs` JSON if present
    let legacy_rs = home_dir().join("Library/Application Support/easyconnect-rs/profiles.json");
    if legacy_rs.exists() {
        report.sources_checked.push(legacy_rs.display().to_string());
        if let Ok(text) = fs::read_to_string(&legacy_rs)
            && let Ok(prev_cfg) = serde_json::from_str::<AppConfig>(&text)
        {
            for prof in prev_cfg.profiles {
                let exists = cfg.profiles.iter().any(|p| p.id == prof.id);
                if !exists || overwrite_existing {
                    cfg.upsert_profile(prof.clone());
                    report.migrated_profiles.push(prof.id.clone());
                }
                if let Some(pw) = keychain::get_password(&prof.id) {
                    keychain::set_password(&prof.id, pw.as_str())?;
                    if !report.migrated_passwords.contains(&prof.id) {
                        report.migrated_passwords.push(prof.id.clone());
                    }
                }
            }
            if cfg.active_profile.is_empty() && !prev_cfg.active_profile.is_empty() {
                cfg.active_profile = prev_cfg.active_profile;
            }
        }
    }

    // 2. Migrate from EZ4Connect INI profiles if present
    let ez4_dir = home_dir().join("Library/Preferences/EZ4Connect");
    let mut ini_sources: Vec<(String, PathBuf)> = Vec::new();
    let default_ini = ez4_dir.join("config.ini");
    if default_ini.exists() {
        ini_sources.push(("default".to_owned(), default_ini));
    }
    let profiles_dir = ez4_dir.join("profiles");
    if let Ok(entries) = fs::read_dir(&profiles_dir) {
        let mut extra: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("ini") {
                    let stem = p.file_stem()?.to_str()?.to_owned();
                    if stem != "state" {
                        return Some((stem, p));
                    }
                }
                None
            })
            .collect();
        extra.sort_by(|a, b| a.0.cmp(&b.0));
        ini_sources.extend(extra);
    }

    for (id, path) in ini_sources {
        report.sources_checked.push(path.display().to_string());
        if let Some((mut prof, maybe_pw)) = parse_ini_profile(&id, &path) {
            let exists = cfg.profiles.iter().any(|p| p.id == prof.id);
            if !exists || overwrite_existing {
                if let Some(prev) = cfg.profiles.iter().find(|p| p.id == prof.id)
                    && prev.server == prof.server
                    && prev.port == prof.port
                {
                    prof.cert_sha256 = prev.cert_sha256.clone();
                }
                cfg.upsert_profile(prof.clone());
                report.migrated_profiles.push(prof.id.clone());
            }
            if let Some(pw) = maybe_pw
                && (!keychain::has_password(&id) || overwrite_existing)
            {
                keychain::set_password(&id, pw.as_str())?;
                if !report.migrated_passwords.contains(&id) {
                    report.migrated_passwords.push(id.clone());
                }
            }
        }
    }

    // 3. Fallback: inspect official EasyConnect.app conf/setting_*.json (if installed or backed up)
    let mut official_conf_dirs = vec![PathBuf::from(
        "/Applications/EasyConnect.app/Contents/Resources/conf",
    )];
    let backup_root = home_dir().join("Library/Application Support/EasyConnect-upgrade-backups");
    if let Ok(entries) = fs::read_dir(&backup_root) {
        let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        if let Some(latest) = dirs.last() {
            official_conf_dirs
                .push(latest.join("Applications/EasyConnect.app/Contents/Resources/conf"));
        }
    }

    for conf_dir in official_conf_dirs {
        let Ok(files) = fs::read_dir(&conf_dir) else {
            continue;
        };
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            if !(name.starts_with("setting_") && name.ends_with(".json")) {
                continue;
            }
            let p = f.path();
            report.sources_checked.push(p.display().to_string());
            if let Ok(text) = fs::read_to_string(&p)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
                && let Some(vpn_map) = val.get("vpn").and_then(|v| v.as_object())
            {
                for (encoded_url, entry) in vpn_map {
                    let raw_url = percent_decode(encoded_url);
                    if let Ok(parsed) = url::Url::parse(&raw_url)
                        && let Some(host) = parsed.host_str()
                    {
                        let port = parsed.port_or_known_default().unwrap_or(443);
                        if cfg
                            .profiles
                            .iter()
                            .any(|p| p.server.eq_ignore_ascii_case(host) && p.port == port)
                        {
                            continue;
                        }
                        let username = entry
                            .pointer("/loginInfo/userName")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        let id = if cfg.profiles.is_empty() {
                            "default".to_owned()
                        } else {
                            host.replace('.', "-")
                        };
                        let prof = Profile {
                            id: id.clone(),
                            name: format!("{host}:{port}"),
                            protocol: "easyconnect".to_owned(),
                            server: host.to_owned(),
                            port,
                            username,
                            remember_password: true,
                            auto_connect: false,
                            auto_reconnect: true,
                            socks_port: DEFAULT_SOCKS_PORT,
                            http_port: DEFAULT_HTTP_PORT,
                            cert_sha256: None,
                            aliases: vec![id.clone(), host.to_owned()],
                        };
                        cfg.upsert_profile(prof);
                        report.migrated_profiles.push(id);
                    }
                }
            }
        }
    }

    if cfg.active_profile.is_empty() || !cfg.profiles.iter().any(|p| p.id == cfg.active_profile) {
        if cfg.profiles.iter().any(|p| p.id == "default") {
            cfg.active_profile = "default".to_owned();
        } else if let Some(first) = cfg.profiles.first() {
            cfg.active_profile = first.id.clone();
        }
    }

    save_config(&cfg)?;
    Ok(report)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
