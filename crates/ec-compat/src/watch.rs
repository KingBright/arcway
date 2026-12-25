use crate::{Error, Result};
use url::Url;

const SENSITIVE_XML_FIELDS: &[&str] = &[
    "TWFID",
    "CSRF_RAND_CODE",
    "RSA_ENCRYPT_KEY",
    "RSA_ENCRYPT_EXP",
    "PASSWORD",
    "TOKEN",
    "COOKIE",
    "SESSIONID",
    "SID",
];

const SENSITIVE_FIELD_MARKERS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "COOKIE",
    "SESSION",
    "CSRF",
    "RSA_ENCRYPT",
    "TWFID",
];

pub fn is_sensitive_field(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SENSITIVE_XML_FIELDS.contains(&upper.as_str())
        || SENSITIVE_FIELD_MARKERS
            .iter()
            .any(|marker| upper.contains(marker))
}

pub fn endpoint_url(base_url: &str, path: &str) -> Result<String> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(Error("gateway endpoint must be an origin-relative path".into()));
    }
    let base = Url::parse(base_url).map_err(|_| Error("invalid base_url".into()))?;
    let joined = base
        .join(path)
        .map_err(|_| Error("cannot join gateway endpoint path".into()))?;
    if joined.origin() != base.origin() {
        return Err(Error("gateway endpoint escaped origin".into()));
    }
    Ok(joined.into())
}

pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}
