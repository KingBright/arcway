use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub const KEYCHAIN_SERVICE: &str = "arcway";
const LEGACY_KEYCHAIN_SERVICES: &[&str] = &["easyconnect-rs", "easyconnect-mcp"];

fn security_get(service: &str, account: &str) -> Option<Zeroizing<String>> {
    let output = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", service, "-a", account, "-g"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    for line in stderr.lines() {
        if let Some(rest) = line.strip_prefix("password: 0x") {
            let hex_part = rest.split_whitespace().next().unwrap_or("");
            if let Ok(bytes) = decode_hex(hex_part)
                && let Ok(val) = String::from_utf8(bytes)
                && !val.is_empty()
            {
                return Some(Zeroizing::new(val));
            }
        } else if let Some(rest) = line.strip_prefix("password: \"")
            && let Some(val) = rest.strip_suffix('"')
            && !val.is_empty()
        {
            return Some(Zeroizing::new(val.to_owned()));
        }
    }
    None
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex char"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| anyhow::anyhow!("invalid hex char"))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn get_password(profile_id: &str) -> Option<Zeroizing<String>> {
    if let Some(pw) = security_get(KEYCHAIN_SERVICE, profile_id) {
        return Some(pw);
    }
    for legacy in LEGACY_KEYCHAIN_SERVICES {
        if let Some(pw) = security_get(legacy, profile_id) {
            return Some(pw);
        }
    }
    None
}

pub fn has_password(profile_id: &str) -> bool {
    get_password(profile_id).is_some()
}

pub fn set_password(profile_id: &str, password: &str) -> Result<()> {
    if profile_id.is_empty() || profile_id.contains('"') || profile_id.contains('\n') {
        bail!("invalid profile id for keychain");
    }
    if password.is_empty() {
        bail!("password cannot be empty");
    }
    // Use `security -i` + `-X <hex>` so credentials never appear in process argv.
    let hex_pw = Zeroizing::new(encode_hex(password.as_bytes()));
    let cmd = Zeroizing::new(format!(
        "add-generic-password -U -s \"{KEYCHAIN_SERVICE}\" -a \"{profile_id}\" -X \"{}\"\n",
        hex_pw.as_str()
    ));
    let mut child = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to launch /usr/bin/security")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cmd.as_bytes())
            .context("failed to write keychain command")?;
    }
    let output = child.wait_with_output().context("security -i wait failed")?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("macOS Keychain write failed: {}", err.trim());
    }
    Ok(())
}

pub fn delete_password(profile_id: &str) -> Result<()> {
    let _ = Command::new("/usr/bin/security")
        .args([
            "delete-generic-password",
            "-s",
            KEYCHAIN_SERVICE,
            "-a",
            profile_id,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    for legacy in LEGACY_KEYCHAIN_SERVICES {
        let _ = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", legacy, "-a", profile_id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    Ok(())
}
