use std::env;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshContext {
    pub original_command: Option<String>,
    pub client_ip: Option<String>,
    pub client_port: Option<String>,
    pub ssh_user: Option<String>,
    pub key_type: Option<String>,
    pub key_fingerprint: Option<String>,
}

impl SshContext {
    pub fn from_env() -> Self {
        let original_command = env::var("SSH_ORIGINAL_COMMAND").ok();
        let (client_ip, client_port) = env::var("SSH_CONNECTION")
            .ok()
            .or_else(|| env::var("SSH_CLIENT").ok())
            .map(|raw| parse_ssh_connection(&raw))
            .unwrap_or((None, None));
        let ssh_user = env::var("USER")
            .ok()
            .or_else(|| env::var("LOGNAME").ok());
        let (key_type, key_fingerprint) = env::var("SSH_USER_AUTH")
            .ok()
            .and_then(|p| parse_auth_info_file(Path::new(&p)))
            .unwrap_or((None, None));

        Self {
            original_command,
            client_ip,
            client_port,
            ssh_user,
            key_type,
            key_fingerprint,
        }
    }
}

pub fn parse_ssh_connection(raw: &str) -> (Option<String>, Option<String>) {
    let mut parts = raw.split_whitespace();
    let ip = parts.next().map(ToOwned::to_owned);
    let port = parts.next().map(ToOwned::to_owned);
    (ip, port)
}

pub fn parse_auth_info_file(path: &Path) -> Option<(Option<String>, Option<String>)> {
    let content = fs::read_to_string(path).ok()?;
    parse_auth_info_str(&content)
}

pub fn parse_auth_info_str(content: &str) -> Option<(Option<String>, Option<String>)> {
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "publickey" {
            let key_type = parts[1].to_string();
            let fp = openssh_sha256_fingerprint_from_b64(parts[2]);
            return Some((Some(key_type), fp));
        }
    }
    None
}

pub fn openssh_sha256_fingerprint_from_b64(key_b64: &str) -> Option<String> {
    let blob = base64_decode(key_b64)?;
    let digest = Sha256::digest(&blob);
    Some(format!("SHA256:{}", base64_encode_nopad(&digest)))
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = b64_val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(chunk[2])?;
            let d = b64_val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_encode_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));

    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}
