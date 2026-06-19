use jni::objects::{JClass, JValue};
use jni::sys::jint;
use jni::JNIEnv;

pub fn set_background_priority(env: &mut JNIEnv) {
    let class = match env.find_class("android/os/Process") {
        Ok(c) => c,
        Err(_) => return,
    };
    let _ = env.call_static_method(
        class,
        "setThreadPriority",
        "(I)V",
        &[JValue::Int(10)],
    );
}

pub fn set_watchdog_thread_name(env: &mut JNIEnv, name: &str) {
    let thread_class = match env.find_class("java/lang/Thread") {
        Ok(c) => c,
        Err(_) => return,
    };
    let current = match env.call_static_method(
        thread_class,
        "currentThread",
        "()Ljava/lang/Thread;",
        &[],
    ) {
        Ok(o) => o.l().unwrap(),
        Err(_) => return,
    };
    let jname = match env.new_string(name) {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = env.call_method(
        current,
        "setName",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&jname)],
    );
}

pub fn notify_threat(
    env: &mut JNIEnv,
    class: &JClass,
    score: u32,
) {
    let _ = env.call_static_method(
        class,
        "onThreatDetected",
        "(I)V",
        &[JValue::Int(score as jint)],
    );
}

#[cfg(not(test))]
pub fn notify_batched(
    vm: &jni::JavaVM,
    class_name: &str,
    score: u32,
) {
    static LAST_NOTIFY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static ACCUM: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    ACCUM.fetch_or(score, std::sync::atomic::Ordering::Relaxed);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let last = LAST_NOTIFY.load(std::sync::atomic::Ordering::Relaxed);

    if now - last < 10 && score < 100 {
        return;
    }

    let total = ACCUM.swap(0, std::sync::atomic::Ordering::Relaxed);
    LAST_NOTIFY.store(now, std::sync::atomic::Ordering::Relaxed);

    if total == 0 {
        return;
    }

    if let Ok(mut env) = vm.attach_current_thread() {
        if let Ok(class) = env.find_class(class_name) {
            notify_threat(&mut env, &class, total);
        }
    }
}

#[cfg(test)]
pub fn notify_batched(
    _vm: &jni::JavaVM,
    _class_name: &str,
    _score: u32,
) {
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_jni_mock_exists() {
        let _ = super::notify_batched;
    }
}
