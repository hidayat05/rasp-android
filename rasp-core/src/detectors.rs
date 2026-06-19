use crate::syscall;

const BUF: usize = 4096;

thread_local! {
    static SCRATCH: std::cell::RefCell<[u8; BUF]> =
        std::cell::RefCell::new([0u8; BUF]);
}

#[derive(Default, Clone, Copy)]
pub struct ThreatScore {
    pub raw: u32,
}

impl ThreatScore {
    pub const SAFE: ThreatScore = ThreatScore { raw: 0 };
    pub const fn new(v: u32) -> Self { Self { raw: v } }
    pub fn is_threat(self) -> bool { self.raw > 0 }
    pub fn merge(&mut self, other: ThreatScore) { self.raw |= other.raw; }
}

const FLAG_ROOT: u32     = 1 << 0;
const FLAG_EMULATOR: u32 = 1 << 1;
const FLAG_DEBUGGER: u32 = 1 << 2;
const FLAG_HOOKING: u32  = 1 << 3;
const FLAG_EBPF: u32     = 1 << 4;
const FLAG_PIF: u32      = 1 << 5;

fn file_contains(path: &str, patterns: &[&str]) -> bool {
    SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        let buf_slice: &mut [u8] = &mut *buf;
        if let Some(n) = syscall::read_small_file(path.as_bytes(), buf_slice) {
            let content = unsafe { core::str::from_utf8_unchecked(&buf_slice[..n]) };
            for pat in patterns {
                if content.contains(pat) {
                    return true;
                }
            }
        }
        false
    })
}

fn path_exists(path: &str) -> bool {
    let path_bytes = path.as_bytes();
    let fd = syscall::openat(path_bytes);
    if fd >= 0 {
        syscall::close(fd);
        true
    } else {
        false
    }
}

pub fn check_root() -> ThreatScore {
    let su_paths = [
        "/system/xbin/su",
        "/system/bin/su",
        "/sbin/su",
        "/data/adb/magisk",
        "/data/adb/ksu",
    ];

    for path in &su_paths {
        if path_exists(path) {
            return ThreatScore::new(FLAG_ROOT);
        }
    }

    let maps_patterns = ["magisk", "ksud", "zygisk", "kernelsu"];
    if file_contains("/proc/self/maps", &maps_patterns) {
        return ThreatScore::new(FLAG_ROOT);
    }

    ThreatScore::SAFE
}

pub fn check_debugger() -> ThreatScore {
    SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        let buf_slice: &mut [u8] = &mut *buf;
        if let Some(n) = syscall::read_small_file(b"/proc/self/status", buf_slice) {
            let s = unsafe { core::str::from_utf8_unchecked(&buf_slice[..n]) };
            for line in s.lines() {
                if line.starts_with("TracerPid:") {
                    if line[10..].trim() != "0" {
                        return ThreatScore::new(FLAG_DEBUGGER);
                    }
                }
            }
        }
        ThreatScore::SAFE
    })
}

pub fn check_emulator() -> ThreatScore {
    if file_contains("/proc/cpuinfo", &["Goldfish", "Ranchu", "QEMU"]) {
        return ThreatScore::new(FLAG_EMULATOR);
    }
    if file_contains("/proc/tty/drivers", &["goldfish"]) {
        return ThreatScore::new(FLAG_EMULATOR);
    }
    ThreatScore::SAFE
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn measure_syscall_cycle(samples: u32) -> u64 {
    let mut total: u64 = 0;
    for _ in 0..samples {
        let start: u64;
        let end: u64;
        unsafe {
            core::arch::asm!(
                "mrs {s}, CNTVCT_EL0",
                "mov x8, #172",
                "svc #0",
                "mrs {e}, CNTVCT_EL0",
                s = out(reg) start,
                e = out(reg) end,
                out("x0") _, out("x8") _,
            );
        }
        total += end.wrapping_sub(start);
    }
    total / samples as u64
}

#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
fn measure_syscall_cycle(samples: u32) -> u64 {
    let mut total: u64 = 0;
    for _ in 0..samples {
        let start = std::time::Instant::now();
        let _ = syscall::getpid();
        let end = std::time::Instant::now();
        total += end.duration_since(start).as_nanos() as u64;
    }
    total / samples as u64
}

pub fn check_hooking_timing() -> ThreatScore {
    let baseline = measure_syscall_cycle(5);
    let suspect = measure_syscall_cycle(5);

    if suspect > baseline * 3 && suspect > 500 {
        return ThreatScore::new(FLAG_HOOKING);
    }

    let maps_patterns = ["frida", "gadget", "xposed", "libriru", "libwhale"];
    if file_contains("/proc/self/maps", &maps_patterns) {
        return ThreatScore::new(FLAG_HOOKING);
    }

    ThreatScore::SAFE
}

pub fn check_ebpf_tracepoint() -> ThreatScore {
    let event_path = "/sys/kernel/tracing/events/syscalls/sys_enter_openat/enable";
    if file_contains(event_path, &["1"]) {
        return ThreatScore::new(FLAG_EBPF);
    }

    if path_exists("/sys/kernel/btf/vmlinux") {
        return ThreatScore::new(FLAG_EBPF);
    }

    ThreatScore::SAFE
}

pub fn check_pif_spoof() -> ThreatScore {
    if file_contains("/proc/self/maps", &["InMemoryDexClassLoader"]) {
        return ThreatScore::new(FLAG_PIF);
    }
    ThreatScore::SAFE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_score_safe() {
        let ts = ThreatScore::SAFE;
        assert!(!ts.is_threat());
        assert_eq!(ts.raw, 0);
    }

    #[test]
    fn test_threat_score_new() {
        let ts = ThreatScore::new(42);
        assert!(ts.is_threat());
        assert_eq!(ts.raw, 42);
    }

    #[test]
    fn test_threat_score_default() {
        let ts = ThreatScore::default();
        assert!(!ts.is_threat());
    }

    #[test]
    fn test_threat_score_merge_or() {
        let mut a = ThreatScore::new(0b0011);
        let b = ThreatScore::new(0b0101);
        a.merge(b);
        assert_eq!(a.raw, 0b0111);
    }

    #[test]
    fn test_threat_score_merge_zero() {
        let mut a = ThreatScore::new(5);
        a.merge(ThreatScore::SAFE);
        assert_eq!(a.raw, 5);
    }

    #[test]
    fn test_flags_distinct() {
        let flags = [FLAG_ROOT, FLAG_EMULATOR, FLAG_DEBUGGER, FLAG_HOOKING, FLAG_EBPF, FLAG_PIF];
        for i in 0..flags.len() {
            for j in i + 1..flags.len() {
                assert_eq!(flags[i] & flags[j], 0, "flags {} and {} overlap: {:#x} & {:#x}", i, j, flags[i], flags[j]);
            }
        }
    }

    #[test]
    fn test_path_exists_true() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_test_exists.txt");
        std::fs::write(&p, b"test").unwrap();
        assert!(path_exists(p.to_str().unwrap()));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_path_exists_false() {
        assert!(!path_exists("/nonexistent_rasp_test_file_xyzzy"));
    }

    #[test]
    fn test_path_exists_empty_string() {
        assert!(!path_exists(""));
    }

    #[test]
    fn test_file_contains_found() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_test_contains.txt");
        std::fs::write(&p, b"hello world pattern42 end").unwrap();
        assert!(file_contains(p.to_str().unwrap(), &["pattern42"]));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_file_contains_not_found() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_test_nocontains.txt");
        std::fs::write(&p, b"hello world").unwrap();
        assert!(!file_contains(p.to_str().unwrap(), &["pattern42"]));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_file_contains_missing_file() {
        assert!(!file_contains("/nonexistent_rasp_test", &["anything"]));
    }

    #[test]
    fn test_file_contains_multiple_patterns() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_test_multi.txt");
        std::fs::write(&p, b"foo bar").unwrap();
        assert!(file_contains(p.to_str().unwrap(), &["notfound", "bar"]));
        assert!(!file_contains(p.to_str().unwrap(), &["notfound1", "notfound2"]));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_file_contains_empty_file() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_test_empty_contains.txt");
        std::fs::write(&p, b"").unwrap();
        assert!(!file_contains(p.to_str().unwrap(), &["anything"]));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_file_contains_empty_pattern() {
        let dir = std::env::temp_dir();
        let p = dir.join("rasp_test_emptypat.txt");
        std::fs::write(&p, b"content").unwrap();
        assert!(file_contains(p.to_str().unwrap(), &[""]));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn test_check_root_safe_on_host() {
        let ts = check_root();
        assert!(!ts.is_threat());
    }

    #[test]
    fn test_check_debugger_safe_on_host() {
        let ts = check_debugger();
        assert!(!ts.is_threat());
    }

    #[test]
    fn test_check_emulator_safe_on_host() {
        let ts = check_emulator();
        assert!(!ts.is_threat());
    }

    #[test]
    fn test_check_hooking_timing_returns_safe_on_host() {
        let ts = check_hooking_timing();
        assert!(!ts.is_threat());
    }

    #[test]
    fn test_check_ebpf_tracepoint_safe_on_host() {
        let ts = check_ebpf_tracepoint();
        assert!(!ts.is_threat());
    }

    #[test]
    fn test_check_pif_spoof_safe_on_host() {
        let ts = check_pif_spoof();
        assert!(!ts.is_threat());
    }

    #[test]
    fn test_measure_syscall_cycle_nonzero() {
        let avg = measure_syscall_cycle(5);
        assert!(avg > 0, "cycle measurement should be positive, got {}", avg);
    }

    #[test]
    fn test_measure_syscall_cycle_various_samples() {
        let avg1 = measure_syscall_cycle(1);
        let avg5 = measure_syscall_cycle(5);
        // On fast hosts with low timer resolution, avg may be 0
        assert!(avg1 < 1_000_000, "avg1={} too large", avg1);
        assert!(avg5 < 1_000_000, "avg5={} too large", avg5);
    }

    #[test]
    fn test_check_hooking_timing_latency_check() {
        let baseline = measure_syscall_cycle(5);
        let suspect = measure_syscall_cycle(5);
        let triggered = suspect > baseline * 3 && suspect > 500;
        if triggered {
            assert_eq!(check_hooking_timing().raw, FLAG_HOOKING);
        } else {
            assert!(!check_hooking_timing().is_threat());
        }
    }
}
