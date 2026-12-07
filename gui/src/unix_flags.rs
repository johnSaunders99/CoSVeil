//! The GUI has no direct libc dependency. Keep its two native flag users on
//! the same explicit target-ABI allowlist; do not guess for a new target.
macro_rules! native_flags {
    ($($abi:meta => $pair:expr),+ $(,)?) => {
        $(#[cfg($abi)] const FLAGS: (i32, i32) = $pair;)+
        #[cfg(not(any($($abi),+)))]
        const FLAGS: (i32, i32) = { compile_error!("unsupported Unix ABI constants"); (0, 0) };
    }
}

// (O_NOFOLLOW, O_NONBLOCK), from the respective fcntl.h ABIs.
native_flags! {
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86",
        target_arch = "riscv64", target_arch = "loongarch64")) => (0x20000, 0x800),
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")) => (0x8000, 0x800),
    all(target_os = "macos", any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "x86")) => (0x100, 4),
    all(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"),
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm",
            target_arch = "mips", target_arch = "powerpc", target_arch = "powerpc64",
            target_arch = "riscv64", target_arch = "sparc64")) => (0x100, 4),
}
pub(crate) const O_NOFOLLOW: i32 = FLAGS.0;
pub(crate) const O_NONBLOCK: i32 = FLAGS.1;
