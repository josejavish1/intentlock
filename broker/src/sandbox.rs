#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!(
    "Unsupported target architecture: IntentLock Seccomp sandbox requires x86_64 or aarch64"
);

use std::process::Stdio;
use tokio::process::{Child, Command};

pub struct SecureCommand {
    cmd: Command,
}

pub struct ContainedCommand {
    cmd: Command,
    parent_fds: Vec<i32>,
}

impl SecureCommand {
    pub fn new(program: &str) -> Self {
        let mut cmd = Command::new(program);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Self { cmd }
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.cmd.args(args);
        self
    }

    pub fn apply_containment(mut self) -> std::io::Result<ContainedCommand> {
        let scratch_dir = Self::initialize_scratch_directory()?;
        Self::isolate_env(&mut self.cmd, &scratch_dir);

        // Pre-open Landlock directory file descriptors in the parent process before fork()
        // to guarantee 100% async-signal-safety inside the pre_exec hook.
        let pre_opened = Self::pre_open_landlock_fds(&scratch_dir);
        let parent_fds: Vec<i32> = pre_opened.iter().map(|&(fd, _)| fd).collect();

        // Discover sensitive in-tree credential files in parent process before fork
        let mut mask_paths: Vec<std::ffi::CString> = Vec::new();
        if let Ok(cwd) = std::env::current_dir() {
            for secret in &[
                ".env",
                ".env.local",
                ".env.production",
                ".env.staging",
                ".env.development",
                "id_rsa",
                "id_ed25519",
            ] {
                let path = cwd.join(secret);
                if path.is_file() {
                    if let Ok(canon) = std::fs::canonicalize(&path) {
                        if let Ok(cpath) =
                            std::ffi::CString::new(canon.as_os_str().as_encoded_bytes())
                        {
                            mask_paths.push(cpath);
                        }
                    }
                }
            }
        }

        let max_nproc = std::env::var("INTENTLOCK_MAX_NPROC")
            .ok()
            .and_then(|v| v.parse::<libc::rlim_t>().ok())
            .unwrap_or(200);

        // SAFETY: pre_exec runs in the forked child before execve; only async-signal-safe syscalls are executed.
        unsafe {
            self.cmd
                .pre_exec(move || Self::kernel_containment(&pre_opened, &mask_paths, max_nproc));
        }
        Ok(ContainedCommand {
            cmd: self.cmd,
            parent_fds,
        })
    }

    fn initialize_scratch_directory() -> std::io::Result<std::path::PathBuf> {
        #[cfg(unix)]
        // SAFETY: geteuid is a stateless, thread-safe POSIX syscall that cannot fail.
        let uid = unsafe { libc::geteuid() };
        #[cfg(not(unix))]
        let uid = 1000;

        let scratch_base = if let Ok(custom) = std::env::var("INTENTLOCK_SCRATCH_DIR") {
            let p = std::path::PathBuf::from(custom.trim());
            p
        } else if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
            let p = std::path::PathBuf::from(runtime.trim());
            if p.is_dir() {
                p.join("intentlock_scratch")
            } else {
                std::path::PathBuf::from(format!("/tmp/intentlock_scratch_{}", uid))
            }
        } else {
            std::path::PathBuf::from(format!("/tmp/intentlock_scratch_{}", uid))
        };

        // If scratch exists, verify it is strictly owned by current UID and is NOT a symlink
        if let Ok(meta) = std::fs::symlink_metadata(&scratch_base) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.file_type().is_symlink() || meta.uid() != uid {
                    let _ = std::fs::remove_file(&scratch_base);
                    let _ = std::fs::remove_dir_all(&scratch_base);
                }
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            let _ = builder.create(&scratch_base);
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::create_dir_all(&scratch_base);
        }

        Ok(scratch_base)
    }

    fn isolate_env(cmd: &mut Command, scratch_dir: &std::path::Path) {
        const ALLOWED_VARS: &[&str] = &[
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "LANG",
            "LC_ALL",
            "TERM",
            "VIRTUAL_ENV",
            "PYTHONPATH",
        ];

        cmd.env_clear();
        for &key in ALLOWED_VARS {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        cmd.env("TMPDIR", scratch_dir);
    }

    fn pre_open_landlock_fds(scratch_dir: &std::path::Path) -> Vec<(i32, u64)> {
        let mut list = Vec::new();

        let read_actions: u64 = (1 << 0)  // EXECUTE
            | (1 << 2)                    // READ_FILE
            | (1 << 3); // READ_DIR

        // W^X Enforcement: scratch directory has read + write actions but strictly NO EXECUTE
        let write_actions_no_exec: u64 = (1 << 1)  // WRITE_FILE
            | (1 << 2)                             // READ_FILE
            | (1 << 3)                             // READ_DIR
            | (1 << 4)                             // REMOVE_DIR
            | (1 << 5)                             // REMOVE_FILE
            | (1 << 7)                             // MAKE_DIR
            | (1 << 8)                             // MAKE_REG
            | (1 << 12)                            // MAKE_SYM
            | (1 << 13)                            // REFER (ABI v2)
            | (1 << 14); // TRUNCATE (ABI v3)

        let try_open = |list: &mut Vec<(i32, u64)>, path: &std::path::Path, access: u64| {
            if let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
                // SAFETY: Opening canonical directory paths with O_PATH creates inert, unprivileged directory descriptors.
                let fd = unsafe {
                    libc::open(
                        cpath.as_ptr(),
                        libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY,
                    )
                };
                if fd >= 0 {
                    list.push((fd, access));
                }
            }
        };

        for sys_dir in &["/usr", "/lib", "/lib64", "/bin", "/proc", "/opt"] {
            if let Ok(canon) = std::fs::canonicalize(sys_dir) {
                try_open(&mut list, &canon, read_actions);
            }
        }
        let read_actions_no_exec: u64 = (1 << 2)  // READ_FILE
            | (1 << 3); // READ_DIR

        // /etc gets READ_FILE | READ_DIR only (strictly NO EXECUTE on /etc)
        if let Ok(canon) = std::fs::canonicalize("/etc") {
            try_open(&mut list, &canon, read_actions_no_exec);
        }

        // /dev directory gets READ_FILE | READ_DIR only (NO EXECUTE, NO WRITE_FILE on /dev directory)
        if let Ok(canon) = std::fs::canonicalize("/dev") {
            try_open(&mut list, &canon, read_actions_no_exec);
        }

        // Open individual inert character device nodes for reading/writing without granting broad /dev write access
        for dev_node in &["/dev/null", "/dev/zero", "/dev/full"] {
            if let Ok(cpath) = std::ffi::CString::new(*dev_node) {
                // SAFETY: Opening specific character device files with O_PATH creates inert file descriptors
                let fd = unsafe {
                    libc::open(
                        cpath.as_ptr(),
                        libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                    )
                };
                if fd >= 0 {
                    list.push((fd, (1 << 2) | (1 << 1))); // READ_FILE | WRITE_FILE
                }
            }
        }
        for dev_node in &["/dev/urandom", "/dev/random"] {
            if let Ok(cpath) = std::ffi::CString::new(*dev_node) {
                // SAFETY: Opening specific character device files with O_PATH creates inert file descriptors
                let fd = unsafe {
                    libc::open(
                        cpath.as_ptr(),
                        libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                    )
                };
                if fd >= 0 {
                    list.push((fd, 1 << 2)); // READ_FILE
                }
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            if let Ok(canon) = std::fs::canonicalize(&cwd) {
                try_open(&mut list, &canon, read_actions);
            }
        }
        if let Ok(ve) = std::env::var("VIRTUAL_ENV") {
            if let Ok(canon) = std::fs::canonicalize(ve) {
                try_open(&mut list, &canon, read_actions);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let local_path = std::path::Path::new(&home).join(".local");
            if let Ok(canon) = std::fs::canonicalize(&local_path) {
                try_open(&mut list, &canon, read_actions);
            }
        }

        let try_open_scratch = |list: &mut Vec<(i32, u64)>, path: &std::path::Path| {
            if let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
                // SAFETY: Opening scratch directory with O_DIRECTORY | O_NOFOLLOW strictly rejects symlinks
                let fd = unsafe {
                    libc::open(
                        cpath.as_ptr(),
                        libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
                    )
                };
                if fd >= 0 {
                    // SAFETY: Initializing zeroed libc::stat buffer for fstat call.
                    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
                    // SAFETY: fstat checks ownership and permissions on the verified, already-opened file descriptor
                    let valid = unsafe {
                        libc::fstat(fd, &mut st) == 0
                            && st.st_uid == libc::geteuid()
                            && (st.st_mode & 0o022) == 0
                    };
                    if valid {
                        list.push((fd, write_actions_no_exec));
                    } else {
                        // SAFETY: Close unverified or foreign-owned file descriptor
                        unsafe {
                            libc::close(fd);
                        }
                    }
                }
            }
        };

        try_open_scratch(&mut list, scratch_dir);

        list
    }

    fn kernel_containment(
        pre_opened: &[(i32, u64)],
        mask_paths: &[std::ffi::CString],
        max_nproc: libc::rlim_t,
    ) -> std::io::Result<()> {
        // SAFETY: Only async-signal-safe syscalls are executed in this child pre_exec hook.
        unsafe {
            // Detach controlling terminal to prevent TIOCSTI ioctl keystroke injection
            libc::setsid();

            // Attempt unshare with mount namespace (CLONE_NEWNS) to allow in-tree credential masking
            let flags_mount = libc::CLONE_NEWUSER
                | libc::CLONE_NEWNS
                | libc::CLONE_NEWIPC
                | libc::CLONE_NEWUTS
                | libc::CLONE_NEWNET;
            let mut mount_ns_active = false;
            if libc::unshare(flags_mount) == 0 {
                mount_ns_active = true;
            } else {
                let fallback_flags = libc::CLONE_NEWUSER
                    | libc::CLONE_NEWIPC
                    | libc::CLONE_NEWUTS
                    | libc::CLONE_NEWNET;
                if libc::unshare(fallback_flags) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }

            // If in-tree secret masking is required by policy, but CLONE_NEWNS failed: fail closed!
            if !mask_paths.is_empty() && !mount_ns_active {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Fail-Closed: CLONE_NEWNS required for mandatory in-tree secret masking",
                ));
            }

            // If mount namespace is active, mask in-tree workspace secrets by bind-mounting /dev/null
            if mount_ns_active && !mask_paths.is_empty() {
                let dev_null = c"/dev/null".as_ptr();
                for mask_path in mask_paths {
                    if libc::mount(
                        dev_null,
                        mask_path.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_RDONLY,
                        std::ptr::null(),
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }

            Self::apply_rlimits(max_nproc)?;

            // PR_SET_PDEATHSIG: child is automatically killed if broker parent exits
            const PR_SET_PDEATHSIG: libc::c_int = 1;
            if libc::prctl(PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // Terminate immediately if parent already exited before prctl
            if libc::getppid() <= 1 {
                libc::_exit(1);
            }

            // PR_SET_DUMPABLE: disable core dumps
            const PR_SET_DUMPABLE: libc::c_int = 4;
            if libc::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // PR_SET_NO_NEW_PRIVS: prevent privilege escalation
            const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
            if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            Self::apply_landlock_fs(pre_opened)?;

            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Self::apply_seccomp_bpf()?;
        }
        Ok(())
    }

    fn apply_rlimits(max_nproc: libc::rlim_t) -> std::io::Result<()> {
        // SAFETY: setrlimit initializes standard POSIX process resource bounds with valid memory references.
        unsafe {
            let rlim_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &rlim_core) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            let rlim_nofile = libc::rlimit {
                rlim_cur: 1024,
                rlim_max: 1024,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &rlim_nofile) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            let rlim_nproc = libc::rlimit {
                rlim_cur: max_nproc,
                rlim_max: max_nproc,
            };
            if libc::setrlimit(libc::RLIMIT_NPROC, &rlim_nproc) != 0 {
                return Err(std::io::Error::last_os_error());
            }

            // Enforce maximum file write size limit (64 MB) to prevent disk exhaustion attacks
            const MAX_FSIZE_BYTES: libc::rlim_t = 64 * 1024 * 1024;
            let rlim_fsize = libc::rlimit {
                rlim_cur: MAX_FSIZE_BYTES,
                rlim_max: MAX_FSIZE_BYTES,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &rlim_fsize) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn apply_landlock_fs(pre_opened: &[(i32, u64)]) -> std::io::Result<()> {
        #[repr(C)]
        struct RulesetAttr {
            handled_access_fs: u64,
        }

        #[repr(C, packed)]
        struct PathBeneath {
            allowed_access: u64,
            parent_fd: i32,
        }

        const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
        const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
        const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
        const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1 << 0;

        // SAFETY: Landlock syscalls are invoked with valid pointers and matching struct sizes.
        unsafe {
            let abi = libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<RulesetAttr>(),
                0,
                LANDLOCK_CREATE_RULESET_VERSION,
            );
            if abi < 1 {
                return Err(std::io::Error::last_os_error());
            }

            let read_actions: u64 = (1 << 0)  // EXECUTE
                | (1 << 2)                    // READ_FILE
                | (1 << 3); // READ_DIR

            // Include full set of mutation actions in handled_access_fs to prevent device/FIFO creation outside scratch
            let mut write_actions: u64 = (1 << 1)  // WRITE_FILE
                | (1 << 4)                         // REMOVE_DIR
                | (1 << 5)                         // REMOVE_FILE
                | (1 << 6)                         // MAKE_CHAR
                | (1 << 7)                         // MAKE_DIR
                | (1 << 8)                         // MAKE_REG
                | (1 << 9)                         // MAKE_SOCK
                | (1 << 10)                        // MAKE_FIFO
                | (1 << 11)                        // MAKE_BLOCK
                | (1 << 12); // MAKE_SYM

            if abi >= 2 {
                write_actions |= 1 << 13; // REFER (ABI v2)
            }
            if abi >= 3 {
                write_actions |= 1 << 14; // TRUNCATE (ABI v3)
            }

            let all_handled = read_actions | write_actions;

            let attr = RulesetAttr {
                handled_access_fs: all_handled,
            };

            let ruleset_fd = libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0,
            );

            if ruleset_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }

            for &(fd, access) in pre_opened {
                let effective_access = access & all_handled;
                if effective_access == 0 {
                    libc::close(fd);
                    continue;
                }
                let pb = PathBeneath {
                    allowed_access: effective_access,
                    parent_fd: fd,
                };
                let res = libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &pb as *const PathBeneath,
                    0,
                );
                libc::close(fd);
                if res < 0 {
                    libc::close(ruleset_fd as i32);
                    return Err(std::io::Error::last_os_error());
                }
            }

            let res = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0);
            libc::close(ruleset_fd as i32);
            if res < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn apply_seccomp_bpf() -> std::io::Result<()> {
        #[repr(C)]
        #[derive(Copy, Clone)]
        struct SockFilter {
            code: u16,
            jt: u8,
            jf: u8,
            k: u32,
        }

        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }

        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_JSET: u16 = 0x40;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;

        const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;
        const SECCOMP_RET_ERRNO: u32 = 0x00050000;
        const SECCOMP_RET_KILL_PROCESS: u32 = 0x80000000;
        const EPERM: u32 = 1;
        const ENOSYS: u32 = 38;

        const SECCOMP_DATA_NR_OFFSET: u32 = 0;
        const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
        const SECCOMP_DATA_ARG0_OFFSET: u32 = 16;

        #[cfg(target_arch = "x86_64")]
        const AUDIT_ARCH: u32 = 0xC000003E;
        #[cfg(target_arch = "x86_64")]
        const SYS_CLONE: u32 = 56;
        #[cfg(target_arch = "x86_64")]
        const ENOSYS_SYSCALLS: &[u32] = &[
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            435, // clone3 (forces glibc to fallback cleanly to clone)
        ];
        #[cfg(target_arch = "x86_64")]
        const EPERM_SYSCALLS: &[u32] = &[
            // Raw sockets & network ingress/egress
            41, // socket
            42, // connect
            49, // bind
            // Process inspection & memory scraping
            101, // ptrace
            103, // syslog
            109, // setpgid (blocks grandchildren detaching from broker PGID)
            112, // setsid (blocks grandchildren creating new sessions)
            135, // personality (blocks disabling ASLR)
            154, // modify_ldt
            278, // vmsplice
            310, // process_vm_readv
            311, // process_vm_writev
            438, // pidfd_getfd
            440, // process_madvise
            448, // process_mrelease
            // eBPF & tracing
            298, // perf_event_open
            321, // bpf
            323, // userfaultfd
            // Namespace & mount breakouts
            133, // mknod (blocks FIFO creation outside scratch)
            155, // pivot_root
            161, // chroot
            165, // mount
            166, // umount2
            259, // mknodat
            272, // unshare
            303, // name_to_handle_at
            304, // open_by_handle_at
            308, // setns
            428, // open_tree
            429, // move_mount
            430, // fsopen
            431, // fsconfig
            432, // fsmount
            433, // fspick
            442, // mount_setattr
            // Fileless execution & IPC channels
            53,  // socketpair
            129, // rt_sigqueueinfo (inter-process signal injection)
            312, // kcmp
            319, // memfd_create
            424, // pidfd_send_signal (inter-process signal injection)
            434, // pidfd_open
            447, // memfd_secret
            // Keyrings (Kernel UAF vectors)
            248, // add_key
            249, // request_key
            250, // keyctl
            // Kernel modification & modules
            167, // swapon
            168, // swapoff
            169, // reboot
            175, // init_module
            176, // delete_module
            246, // kexec_load
            313, // finit_module
            320, // kexec_file_load
        ];

        #[cfg(target_arch = "aarch64")]
        const AUDIT_ARCH: u32 = 0xC00000B7;
        #[cfg(target_arch = "aarch64")]
        const SYS_CLONE: u32 = 220;
        #[cfg(target_arch = "aarch64")]
        const ENOSYS_SYSCALLS: &[u32] = &[
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            435, // clone3
        ];
        #[cfg(target_arch = "aarch64")]
        const EPERM_SYSCALLS: &[u32] = &[
            // Raw sockets & network ingress/egress
            198, // socket
            200, // bind
            203, // connect
            // Process inspection & memory scraping
            92,  // personality
            116, // syslog
            117, // ptrace
            154, // setpgid
            157, // setsid
            75,  // vmsplice
            270, // process_vm_readv
            271, // process_vm_writev
            438, // pidfd_getfd
            440, // process_madvise
            448, // process_mrelease
            // eBPF & tracing
            241, // perf_event_open
            280, // bpf
            282, // userfaultfd
            // Namespace & mount breakouts
            33,  // mknodat
            41,  // pivot_root
            51,  // chroot
            40,  // mount
            39,  // umount2
            97,  // unshare
            264, // name_to_handle_at
            265, // open_by_handle_at
            268, // setns
            428, // open_tree
            429, // move_mount
            430, // fsopen
            431, // fsconfig
            432, // fsmount
            433, // fspick
            442, // mount_setattr
            // Fileless execution & IPC channels
            132, // rt_sigqueueinfo
            199, // socketpair
            272, // kcmp
            279, // memfd_create
            424, // pidfd_send_signal
            434, // pidfd_open
            447, // memfd_secret
            // Keyrings (Kernel UAF vectors)
            217, // add_key
            218, // request_key
            219, // keyctl
            // Kernel modification & modules
            224, // swapon
            225, // swapoff
            142, // reboot
            105, // init_module
            106, // delete_module
            104, // kexec_load
            273, // finit_module
            294, // kexec_file_load
        ];

        // Mask of namespace creation flags for clone syscall
        const CLONE_NEWTIME: u32 = 0x00000080;
        const CLONE_NEWNS: u32 = 0x00020000;
        const CLONE_NEWCGROUP: u32 = 0x02000000;
        const CLONE_NEWUTS: u32 = 0x04000000;
        const CLONE_NEWIPC: u32 = 0x08000000;
        const CLONE_NEWUSER: u32 = 0x10000000;
        const CLONE_NEWPID: u32 = 0x20000000;
        const CLONE_NEWNET: u32 = 0x40000000;
        const CLONE_NEW_MASK: u32 = CLONE_NEWTIME
            | CLONE_NEWNS
            | CLONE_NEWCGROUP
            | CLONE_NEWUTS
            | CLONE_NEWIPC
            | CLONE_NEWUSER
            | CLONE_NEWPID
            | CLONE_NEWNET;

        let mut bpf = [SockFilter {
            code: 0,
            jt: 0,
            jf: 0,
            k: 0,
        }; 256];
        let mut len = 0;
        let mut emit = |f: SockFilter| -> std::io::Result<()> {
            if len >= bpf.len() {
                return Err(std::io::Error::from_raw_os_error(libc::E2BIG));
            }
            bpf[len] = f;
            len += 1;
            Ok(())
        };

        // Verify architecture (terminate immediately on mismatch)
        emit(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARCH_OFFSET,
        })?;
        emit(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH,
        })?;
        emit(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        })?;

        // Load system call number
        emit(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        })?;

        // Reject x32 ABI bit on x86_64
        #[cfg(target_arch = "x86_64")]
        {
            emit(SockFilter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 1,
                k: 0x40000000,
            })?;
            emit(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_KILL_PROCESS,
            })?;
        }

        // Return ENOSYS for io_uring and clone3 to allow clean runtime fallback
        for &sys_nr in ENOSYS_SYSCALLS {
            emit(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: sys_nr,
            })?;
            emit(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO | ENOSYS,
            })?;
        }

        // Inspect clone arguments to block namespace creation (CLONE_NEW*)
        emit(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 3,
            k: SYS_CLONE,
        })?;
        emit(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARG0_OFFSET,
        })?;
        emit(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: CLONE_NEW_MASK,
        })?;
        emit(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | EPERM,
        })?;

        // Reload system call number after clone argument check
        emit(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_NR_OFFSET,
        })?;

        // Return EPERM for privilege escalation and hostile kernel attack surface
        for &sys_nr in EPERM_SYSCALLS {
            emit(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: sys_nr,
            })?;
            emit(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO | EPERM,
            })?;
        }

        // Allow legitimate syscalls
        emit(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        })?;

        let prog = SockFprog {
            len: len as u16,
            filter: bpf.as_ptr(),
        };
        const PR_SET_SECCOMP: libc::c_int = 22;
        const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
        // SAFETY: prctl(PR_SET_SECCOMP) loads a verified BPF program pointer with matching length.
        unsafe {
            if libc::prctl(
                PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &prog as *const _ as libc::c_ulong,
                0,
                0,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

impl ContainedCommand {
    pub fn spawn(mut self) -> std::io::Result<Child> {
        self.cmd.spawn()
    }
}

impl Drop for ContainedCommand {
    fn drop(&mut self) {
        for fd in self.parent_fds.drain(..) {
            // SAFETY: Ensuring any remaining parent file descriptors are closed on drop.
            unsafe {
                libc::close(fd);
            }
        }
    }
}
