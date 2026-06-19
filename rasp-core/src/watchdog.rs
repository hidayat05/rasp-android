use crate::detectors;
use crate::jni_utils;

const CYCLE_ROOT_EMU: u32  = 0;
const CYCLE_HOOK_DBG: u32  = 1;
const CYCLE_HEAVY: u32     = 2;
const CYCLE_EBPF_PIF: u32  = 3;
const CYCLE_LIGHT: u32     = 4;

const THRESHOLD_URGENT: u32 = 1 << 6;

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static PAUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn signal_stop() {
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn signal_pause(paused: bool) {
    PAUSED.store(paused, std::sync::atomic::Ordering::Relaxed);
}

pub fn reset() {
    STOP.store(false, std::sync::atomic::Ordering::Relaxed);
    PAUSED.store(false, std::sync::atomic::Ordering::Relaxed);
}

pub fn is_stopped() -> bool {
    STOP.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn is_paused() -> bool {
    PAUSED.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn run_cycle(cycle: u32) -> (detectors::ThreatScore, u64) {
    let score = match cycle % 5 {
        CYCLE_ROOT_EMU => {
            let mut s = detectors::check_root();
            s.merge(detectors::check_emulator());
            s
        }
        CYCLE_HOOK_DBG => {
            let mut s = detectors::check_hooking_timing();
            s.merge(detectors::check_debugger());
            s
        }
        CYCLE_HEAVY => {
            let mut s = detectors::check_root();
            s.merge(detectors::check_hooking_timing());
            s
        }
        CYCLE_EBPF_PIF => {
            let mut s = detectors::check_ebpf_tracepoint();
            s.merge(detectors::check_pif_spoof());
            s
        }
        CYCLE_LIGHT => {
            let mut s = detectors::check_emulator();
            s.merge(detectors::check_debugger());
            s
        }
        _ => detectors::ThreatScore::SAFE,
    };

    let sleep_secs = if score.raw >= THRESHOLD_URGENT {
        1u64
    } else if cycle % 5 == CYCLE_HEAVY as u32 {
        10u64
    } else {
        4u64
    };

    (score, sleep_secs)
}

pub fn run(vm: jni::JavaVM) {
    let class_dec = crate::obfuscate::xstr!("com/example/rasp/NativeBridge");
    let class_name = class_dec.reveal();
    let class_name_ref: &str = &class_name;

    if let Ok(mut env) = vm.attach_current_thread() {
        jni_utils::set_background_priority(&mut env);
        jni_utils::set_watchdog_thread_name(&mut env, "rasp-watchdog");
    }

    let mut cycle = 0u32;

    loop {
        if STOP.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }

        if PAUSED.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_secs(10));
            cycle = 0;
            continue;
        }

        let (score, sleep_secs) = run_cycle(cycle);
        cycle += 1;

        if score.raw > 0 {
            jni_utils::notify_batched(&vm, class_name_ref, score.raw);
        }

        std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signal_stop() {
        reset();
        assert!(!is_stopped());
        signal_stop();
        assert!(is_stopped());
        reset();
        assert!(!is_stopped());
    }

    #[test]
    fn test_signal_pause() {
        reset();
        assert!(!is_paused());
        signal_pause(true);
        assert!(is_paused());
        signal_pause(false);
        assert!(!is_paused());
    }

    #[test]
    fn test_signal_reset() {
        signal_stop();
        signal_pause(true);
        reset();
        assert!(!is_stopped());
        assert!(!is_paused());
    }

    #[test]
    fn test_run_cycle_root_emu() {
        let (_score, sleep) = run_cycle(0);
        assert!(sleep == 1 || sleep == 4 || sleep == 10);
    }

    #[test]
    fn test_run_cycle_hook_dbg() {
        let (_score, sleep) = run_cycle(1);
        assert!(sleep == 1 || sleep == 4 || sleep == 10);
    }

    #[test]
    fn test_run_cycle_heavy() {
        let (_score, sleep) = run_cycle(2);
        assert!(sleep == 1 || sleep == 4 || sleep == 10);
    }

    #[test]
    fn test_run_cycle_ebpf_pif() {
        let (_score, sleep) = run_cycle(3);
        assert!(sleep == 1 || sleep == 4 || sleep == 10);
    }

    #[test]
    fn test_run_cycle_light() {
        let (_score, sleep) = run_cycle(4);
        assert!(sleep == 1 || sleep == 4 || sleep == 10);
    }

    #[test]
    fn test_run_cycle_unknown() {
        let (score, sleep) = run_cycle(5);
        assert_eq!(score.raw, 0);
        assert!(sleep == 4 || sleep == 10);
    }

    #[test]
    fn test_cycle_wraps_after_5() {
        let (s1, _) = run_cycle(0);
        let (s2, _) = run_cycle(5);
        assert_eq!(s1.raw, s2.raw);
    }

    #[test]
    fn test_heavy_cycle_sleep() {
        let (score, sleep) = run_cycle(2);
        if score.raw >= THRESHOLD_URGENT {
            assert_eq!(sleep, 1);
        } else {
            assert_eq!(sleep, 10);
        }
    }

    #[test]
    fn test_non_heavy_cycle_sleep() {
        for c in [0u32, 1, 3, 4] {
            let (score, sleep) = run_cycle(c);
            if score.raw >= THRESHOLD_URGENT {
                assert_eq!(sleep, 1, "cycle {} should be urgent", c);
            } else {
                assert_eq!(sleep, 4, "cycle {} should be normal", c);
            }
        }
    }

    #[test]
    fn test_urgent_threshold() {
        let mut score = detectors::ThreatScore::SAFE;
        score.merge(detectors::ThreatScore::new(THRESHOLD_URGENT));
        assert_eq!(score.raw, THRESHOLD_URGENT);
    }
}
