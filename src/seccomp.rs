use std::io;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const PR_SET_SECCOMP: libc::c_int = 22;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
// Little-endian Linux x86_64 & aarch64: low 32 bits of seccomp_data.args[0] (socket domain).
const OFFSET_ARG0_LO: u32 = 16;

const AF_UNIX_U32: u32 = 1;

// Reject x32 ABI (__X32_SYSCALL_BIT = 0x4000_0000 on x86_64) and any high-bit spoofed syscall nr.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

// Canonical Linux UAPI io_uring syscall numbers (identical on x86_64 and aarch64).
const SYS_IO_URING_SETUP_U32: u32 = 425;
const SYS_IO_URING_ENTER_U32: u32 = 426;
const SYS_IO_URING_REGISTER_U32: u32 = 427;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_SOCKET_U32: u32 = libc::SYS_socket as u32;

const MAX_BPF_INSNS: usize = 16;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompSpec {
    pub deny_ip_sockets: bool,
    pub deny_unix_sockets: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PreparedSeccomp {
    insns: [SockFilter; MAX_BPF_INSNS],
    len: u16,
}

const fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

impl PreparedSeccomp {
    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Builds a stack-allocated seccomp-bpf program BEFORE fork() so pre_exec performs zero heap I/O.
///
/// Whenever active:
/// - Kills compat-ABI architecture spoofing (`AUDIT_ARCH` check) and x32/high-bit syscall numbers (`nr >= 0x4000_0000`).
/// - Denies `io_uring_setup`/`io_uring_enter`/`io_uring_register` with `EACCES` so children
///   cannot create sockets via `IORING_OP_SOCKET` to bypass `SYS_socket` filtering.
/// - Enforces strict `SYS_socket` allowlisting:
///   - `deny_ip_sockets && deny_unix_sockets`: denies ALL `SYS_socket` calls (`EACCES`).
///   - `deny_ip_sockets && !deny_unix_sockets`: allows ONLY `AF_UNIX`, denying `AF_INET`,
///     `AF_INET6`, `AF_NETLINK`, `AF_PACKET`, `AF_VSOCK`, `AF_ALG`, and all other families.
///   - `!deny_ip_sockets && deny_unix_sockets`: denies `AF_UNIX` while allowing other families.
pub fn prepare_filter(spec: SeccompSpec) -> Option<PreparedSeccomp> {
    if !spec.deny_ip_sockets && !spec.deny_unix_sockets {
        return None;
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        return None;
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let eacces_ret = SECCOMP_RET_ERRNO | ((libc::EACCES as u32) & 0xffff);
        let mut insns = [stmt(BPF_RET_K, SECCOMP_RET_ALLOW); MAX_BPF_INSNS];
        let len: usize = if spec.deny_ip_sockets && spec.deny_unix_sockets {
            // [0..1] Verify native architecture -> wrong arch jumps to [10] KILL_PROCESS
            insns[0] = stmt(BPF_LD_W_ABS, OFFSET_ARCH);
            insns[1] = jump(BPF_JMP_JEQ_K, AUDIT_ARCH, 0, 8);
            // [2..3] Reject x32/high-bit syscall numbers (>= 0x4000_0000) -> [10] KILL_PROCESS
            insns[2] = stmt(BPF_LD_W_ABS, OFFSET_NR);
            insns[3] = jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 6, 0);
            // [4..7] Deny SYS_socket and all io_uring syscalls -> [8] EACCES, else -> [9] ALLOW
            insns[4] = jump(BPF_JMP_JEQ_K, SYS_SOCKET_U32, 3, 0);
            insns[5] = jump(BPF_JMP_JEQ_K, SYS_IO_URING_SETUP_U32, 2, 0);
            insns[6] = jump(BPF_JMP_JEQ_K, SYS_IO_URING_ENTER_U32, 1, 0);
            insns[7] = jump(BPF_JMP_JEQ_K, SYS_IO_URING_REGISTER_U32, 0, 1);
            insns[8] = stmt(BPF_RET_K, eacces_ret);
            insns[9] = stmt(BPF_RET_K, SECCOMP_RET_ALLOW);
            insns[10] = stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS);
            11
        } else {
            // [0..1] Verify native architecture -> wrong arch jumps to [12] KILL_PROCESS
            insns[0] = stmt(BPF_LD_W_ABS, OFFSET_ARCH);
            insns[1] = jump(BPF_JMP_JEQ_K, AUDIT_ARCH, 0, 10);
            // [2..3] Reject x32/high-bit syscall numbers (>= 0x4000_0000) -> [12] KILL_PROCESS
            insns[2] = stmt(BPF_LD_W_ABS, OFFSET_NR);
            insns[3] = jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 8, 0);
            // [4..7] Deny io_uring -> [10] EACCES; inspect SYS_socket -> [8]; other -> [11] ALLOW
            insns[4] = jump(BPF_JMP_JEQ_K, SYS_IO_URING_SETUP_U32, 5, 0);
            insns[5] = jump(BPF_JMP_JEQ_K, SYS_IO_URING_ENTER_U32, 4, 0);
            insns[6] = jump(BPF_JMP_JEQ_K, SYS_IO_URING_REGISTER_U32, 3, 0);
            insns[7] = jump(BPF_JMP_JEQ_K, SYS_SOCKET_U32, 0, 3);
            // [8..9] Inspect socket(domain, ...):
            //   - deny_ip_sockets && !deny_unix_sockets: AF_UNIX -> [11] ALLOW, all others -> [10] EACCES
            //   - !deny_ip_sockets && deny_unix_sockets: AF_UNIX -> [10] EACCES, all others -> [11] ALLOW
            insns[8] = stmt(BPF_LD_W_ABS, OFFSET_ARG0_LO);
            insns[9] = if spec.deny_ip_sockets {
                jump(BPF_JMP_JEQ_K, AF_UNIX_U32, 1, 0)
            } else {
                jump(BPF_JMP_JEQ_K, AF_UNIX_U32, 0, 1)
            };
            insns[10] = stmt(BPF_RET_K, eacces_ret);
            insns[11] = stmt(BPF_RET_K, SECCOMP_RET_ALLOW);
            insns[12] = stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS);
            13
        };

        debug_assert!(len <= MAX_BPF_INSNS);
        Some(PreparedSeccomp {
            insns,
            len: len as u16,
        })
    }
}

/// Installs the prepared seccomp-bpf filter on the current process.
///
/// # Safety
///
/// Async-signal-safe; must be called in `CommandExt::pre_exec` AFTER `PR_SET_NO_NEW_PRIVS`.
pub unsafe fn apply_pre_exec(filter: &PreparedSeccomp) -> io::Result<()> {
    let prog = SockFprog {
        len: filter.len,
        filter: filter.insns.as_ptr(),
    };
    let rc = libc::prctl(
        PR_SET_SECCOMP,
        SECCOMP_MODE_FILTER,
        &prog as *const SockFprog,
        0,
        0,
    );
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_filter_returns_none_when_disabled() {
        assert!(prepare_filter(SeccompSpec {
            deny_ip_sockets: false,
            deny_unix_sockets: false,
        })
        .is_none());
    }

    #[test]
    fn prepare_filter_lengths_and_terminators_are_exact() {
        let ip_only = prepare_filter(SeccompSpec {
            deny_ip_sockets: true,
            deny_unix_sockets: false,
        })
        .unwrap();
        assert_eq!(ip_only.len(), 13);
        assert_eq!(ip_only.insns[11].k, SECCOMP_RET_ALLOW);
        assert_eq!(ip_only.insns[12].k, SECCOMP_RET_KILL_PROCESS);

        let unix_only = prepare_filter(SeccompSpec {
            deny_ip_sockets: false,
            deny_unix_sockets: true,
        })
        .unwrap();
        assert_eq!(unix_only.len(), 13);
        assert_eq!(unix_only.insns[11].k, SECCOMP_RET_ALLOW);
        assert_eq!(unix_only.insns[12].k, SECCOMP_RET_KILL_PROCESS);

        let ip_and_unix = prepare_filter(SeccompSpec {
            deny_ip_sockets: true,
            deny_unix_sockets: true,
        })
        .unwrap();
        assert_eq!(ip_and_unix.len(), 11);
        assert_eq!(ip_and_unix.insns[9].k, SECCOMP_RET_ALLOW);
        assert_eq!(ip_and_unix.insns[10].k, SECCOMP_RET_KILL_PROCESS);
    }
}
