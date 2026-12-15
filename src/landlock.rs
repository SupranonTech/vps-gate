use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
const ABI_V4_NET: u64 = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;

const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;
const ABI_V6_SCOPE: u64 = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;

const ABI_V1_FS: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

const ABI_V2_FS: u64 = ABI_V1_FS | LANDLOCK_ACCESS_FS_REFER;
const ABI_V3_FS: u64 = ABI_V2_FS | LANDLOCK_ACCESS_FS_TRUNCATE;
const ABI_V5_FS: u64 = ABI_V3_FS | LANDLOCK_ACCESS_FS_IOCTL_DEV;

const FILE_ONLY_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE;

// Never grant creation of symlinks, FIFOs, Unix sockets, or device nodes in writable dirs.
const SPECIAL_FILE_MASK: u64 = LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

const ACCESS_READ_EXEC: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const ACCESS_READ_ONLY: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const ACCESS_READ_WRITE: u64 = ABI_V3_FS & !(LANDLOCK_ACCESS_FS_EXECUTE | SPECIAL_FILE_MASK);

const SYSTEM_EXEC_PATHS: &[&str] = &[
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/lib",
    "/lib64",
    "/lib32",
];

const SYSTEM_READ_PATHS: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.preload",
    "/etc/localtime",
    "/usr/share/locale",
    "/usr/share/zoneinfo",
    "/dev/zero",
    "/dev/urandom",
];

const SYSTEM_RDWR_PATHS: &[&str] = &["/dev/null"];

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LandlockMode {
    #[default]
    BestEffort,
    Enforce,
    Off,
}

impl fmt::Display for LandlockMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LandlockMode::BestEffort => write!(f, "best_effort"),
            LandlockMode::Enforce => write!(f, "enforce"),
            LandlockMode::Off => write!(f, "off"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LandlockNetMode {
    #[default]
    Off,
    DenyAll,
    AllowPorts,
}

impl fmt::Display for LandlockNetMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LandlockNetMode::Off => write!(f, "off"),
            LandlockNetMode::DenyAll => write!(f, "deny_all"),
            LandlockNetMode::AllowPorts => write!(f, "allow_ports"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockSpec {
    pub mode: LandlockMode,
    pub net_mode: LandlockNetMode,
    pub binary: PathBuf,
    pub exec_paths: Vec<PathBuf>,
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
    pub tcp_connect_ports: Vec<u16>,
    pub tcp_bind_ports: Vec<u16>,
}

pub struct PreparedLandlock {
    ruleset_fd: OwnedFd,
    pub abi_version: i32,
    pub fs_enforced: bool,
    pub net_enforced: bool,
}

impl PreparedLandlock {
    pub fn raw_fd(&self) -> RawFd {
        self.ruleset_fd.as_raw_fd()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LandlockError {
    Unsupported(String),
    Syscall(String),
}

impl fmt::Display for LandlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LandlockError::Unsupported(msg) => write!(f, "landlock unsupported: {msg}"),
            LandlockError::Syscall(msg) => write!(f, "landlock syscall error: {msg}"),
        }
    }
}

impl std::error::Error for LandlockError {}

pub fn kernel_abi_version() -> Result<i32, LandlockError> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(LandlockError::Unsupported(err.to_string()));
    }
    Ok(rc as i32)
}

fn handled_fs_for_abi(abi: i32) -> u64 {
    match abi {
        1 => ABI_V1_FS,
        2 => ABI_V2_FS,
        3 | 4 => ABI_V3_FS,
        _ => ABI_V5_FS,
    }
}

pub fn prepare_ruleset(spec: &LandlockSpec) -> Result<Option<PreparedLandlock>, LandlockError> {
    let want_fs = spec.mode != LandlockMode::Off;
    let want_net = spec.net_mode != LandlockNetMode::Off;
    if !want_fs && !want_net {
        return Ok(None);
    }

    let strict = spec.mode == LandlockMode::Enforce || (!want_fs && want_net);
    let abi = match kernel_abi_version() {
        Ok(v) if v >= 1 => v,
        Ok(v) => {
            let err = LandlockError::Unsupported(format!("unexpected ABI version {v}"));
            return if strict { Err(err) } else { Ok(None) };
        }
        Err(err) => {
            return if strict { Err(err) } else { Ok(None) };
        }
    };

    let do_net = if want_net {
        if abi >= 4 {
            true
        } else if strict {
            return Err(LandlockError::Unsupported(format!(
                "Landlock ABI v{abi} does not support TCP network confinement (requires ABI >= 4 / Linux >= 6.7)"
            )));
        } else {
            false
        }
    } else {
        false
    };

    let handled_fs = if want_fs { handled_fs_for_abi(abi) } else { 0 };
    let handled_net = if do_net { ABI_V4_NET } else { 0 };
    let do_scope = abi >= 6 && (want_fs || do_net);
    let scoped = if do_scope { ABI_V6_SCOPE } else { 0 };
    if handled_fs == 0 && handled_net == 0 && scoped == 0 {
        return Ok(None);
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
        scoped,
    };
    let attr_size = if do_scope {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else if do_net {
        2 * std::mem::size_of::<u64>()
    } else {
        std::mem::size_of::<u64>()
    };

    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if fd < 0 {
        return Err(LandlockError::Syscall(format!(
            "landlock_create_ruleset: {}",
            io::Error::last_os_error()
        )));
    }
    let ruleset_fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };

    if want_fs {
        add_path_rule(
            ruleset_fd.as_raw_fd(),
            &spec.binary,
            ACCESS_READ_EXEC,
            handled_fs,
            true,
        )?;
        if let Ok(canon_bin) = fs::canonicalize(&spec.binary) {
            if canon_bin != spec.binary {
                add_path_rule(
                    ruleset_fd.as_raw_fd(),
                    &canon_bin,
                    ACCESS_READ_EXEC,
                    handled_fs,
                    true,
                )?;
            }
        }

        for p in SYSTEM_EXEC_PATHS {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                Path::new(p),
                ACCESS_READ_EXEC,
                handled_fs,
                false,
            )?;
        }
        for p in SYSTEM_READ_PATHS {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                Path::new(p),
                ACCESS_READ_ONLY,
                handled_fs,
                false,
            )?;
        }
        for p in SYSTEM_RDWR_PATHS {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                Path::new(p),
                ACCESS_READ_WRITE,
                handled_fs,
                false,
            )?;
        }
        for p in &spec.exec_paths {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                p,
                ACCESS_READ_EXEC,
                handled_fs,
                false,
            )?;
        }
        for p in &spec.read_paths {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                p,
                ACCESS_READ_ONLY,
                handled_fs,
                false,
            )?;
        }
        for p in &spec.write_paths {
            add_path_rule(
                ruleset_fd.as_raw_fd(),
                p,
                ACCESS_READ_WRITE,
                handled_fs,
                false,
            )?;
        }
    }

    if do_net && spec.net_mode == LandlockNetMode::AllowPorts {
        let mut port_rights: BTreeMap<u16, u64> = BTreeMap::new();
        for &port in &spec.tcp_connect_ports {
            *port_rights.entry(port).or_insert(0) |= LANDLOCK_ACCESS_NET_CONNECT_TCP;
        }
        for &port in &spec.tcp_bind_ports {
            *port_rights.entry(port).or_insert(0) |= LANDLOCK_ACCESS_NET_BIND_TCP;
        }
        for (port, allowed_access) in port_rights {
            add_net_port_rule(ruleset_fd.as_raw_fd(), port, allowed_access)?;
        }
    }

    Ok(Some(PreparedLandlock {
        ruleset_fd,
        abi_version: abi,
        fs_enforced: want_fs,
        net_enforced: do_net,
    }))
}

fn add_net_port_rule(
    ruleset_fd: RawFd,
    port: u16,
    allowed_access: u64,
) -> Result<(), LandlockError> {
    let attr = LandlockNetPortAttr {
        allowed_access,
        port: u64::from(port),
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_NET_PORT,
            &attr as *const LandlockNetPortAttr,
            0u32,
        )
    };
    if rc < 0 {
        return Err(LandlockError::Syscall(format!(
            "landlock_add_rule(net_port={port}): {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn add_path_rule(
    ruleset_fd: RawFd,
    path: &Path,
    requested_access: u64,
    handled_fs: u64,
    required: bool,
) -> Result<(), LandlockError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) if !required => return Ok(()),
        Err(e) => {
            return Err(LandlockError::Syscall(format!(
                "metadata '{}': {e}",
                path.display()
            )));
        }
    };

    let mut allowed = requested_access & handled_fs;
    if !meta.is_dir() {
        allowed &= FILE_ONLY_MASK;
    }
    if allowed == 0 {
        return Ok(());
    }

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| LandlockError::Syscall(format!("NUL byte in path '{}'", path.display())))?;

    let raw = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        if !required {
            return Ok(());
        }
        return Err(LandlockError::Syscall(format!(
            "open(O_PATH) '{}': {err}",
            path.display()
        )));
    }
    let path_fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let rule_attr = LandlockPathBeneathAttr {
        allowed_access: allowed,
        parent_fd: path_fd.as_raw_fd(),
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule_attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if rc < 0 {
        return Err(LandlockError::Syscall(format!(
            "landlock_add_rule '{}': {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Applies a prepared Landlock ruleset to the current process.
///
/// # Safety
///
/// `ruleset_fd` must be a valid open Landlock ruleset file descriptor.
/// Async-signal-safe; intended for `CommandExt::pre_exec` after `PR_SET_NO_NEW_PRIVS`.
pub unsafe fn restrict_self_pre_exec(ruleset_fd: RawFd) -> io::Result<()> {
    let rc = libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32);
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
