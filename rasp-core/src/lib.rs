#![allow(dead_code)]

mod chain;
mod detectors;
mod jni_utils;
mod obfuscate;
mod syscall;
mod watchdog;

use jni::objects::{JByteArray, JClass, ReleaseMode};
use jni::sys::{jbyteArray, jint, JNI_ERR, JNI_VERSION_1_6};
use jni::JNIEnv;

#[no_mangle]
#[allow(non_snake_case)]
pub extern "system" fn JNI_OnLoad(
    vm: jni::JavaVM,
    _: *mut std::ffi::c_void,
) -> jint {
    let mut env = match vm.get_env() {
        Ok(e) => e,
        Err(_) => return JNI_ERR,
    };

    let native_bridge = obfuscate::xstr!("com/example/rasp/NativeBridge");
    let class_nb = match env.find_class(&native_bridge.reveal()) {
        Ok(c) => c,
        Err(_) => return JNI_ERR,
    };

    let methods_nb = &[jni::NativeMethod {
        name: obfuscate::xstr!("nativeDispatch").reveal().into(),
        sig: obfuscate::xstr!("([B)[B").reveal().into(),
        fn_ptr: dispatch as *mut std::ffi::c_void,
    }];

    if env.register_native_methods(&class_nb, methods_nb).is_err() {
        return JNI_ERR;
    }

    let rasp_class = obfuscate::xstr!("com/example/rasp/RASP");
    let class_r = match env.find_class(&rasp_class.reveal()) {
        Ok(c) => c,
        Err(_) => return JNI_ERR,
    };

    let methods_r = &[
        jni::NativeMethod {
            name: obfuscate::xstr!("init").reveal().into(),
            sig: obfuscate::xstr!("()V").reveal().into(),
            fn_ptr: rasp_init as *mut std::ffi::c_void,
        },
        jni::NativeMethod {
            name: obfuscate::xstr!("checkRoot").reveal().into(),
            sig: obfuscate::xstr!("()I").reveal().into(),
            fn_ptr: rasp_check_root as *mut std::ffi::c_void,
        },
        jni::NativeMethod {
            name: obfuscate::xstr!("checkDebugger").reveal().into(),
            sig: obfuscate::xstr!("()I").reveal().into(),
            fn_ptr: rasp_check_debugger as *mut std::ffi::c_void,
        },
    ];

    if env.register_native_methods(&class_r, methods_r).is_err() {
        return JNI_ERR;
    }

    if let Ok(vm_clone) = unsafe { jni::JavaVM::from_raw(vm.get_java_vm_pointer()) } {
        std::thread::Builder::new()
            .name("rasp-watchdog".into())
            .stack_size(0x10000)
            .spawn(move || watchdog::run(vm_clone))
            .ok();
    }

    JNI_VERSION_1_6
}

extern "system" fn dispatch(
    mut env: JNIEnv,
    _class: JClass,
    payload: JByteArray,
) -> jbyteArray {
    let elems = match unsafe { env.get_array_elements(&payload, ReleaseMode::NoCopyBack) } {
        Ok(e) => e,
        Err(_) => return std::ptr::null_mut(),
    };

    let bytes = unsafe { std::slice::from_raw_parts(elems.as_ptr() as *const u8, elems.len()) };
    if bytes.len() < 4 {
        return std::ptr::null_mut();
    }

    let cmd_id = u32::from_le_bytes(bytes[..4].try_into().unwrap_or([0u8; 4]));
    let result: [u8; 8] = match cmd_id {
        0x1A3B => (detectors::check_root().raw as u64).to_le_bytes(),
        0x4C7D => (detectors::check_emulator().raw as u64).to_le_bytes(),
        0x9E2F => (detectors::check_hooking_timing().raw as u64).to_le_bytes(),
        0xB1A4 => (detectors::check_ebpf_tracepoint().raw as u64).to_le_bytes(),
        0xD5C8 => (detectors::check_pif_spoof().raw as u64).to_le_bytes(),
        _ => return std::ptr::null_mut(),
    };

    match env.byte_array_from_slice(&result) {
        Ok(arr) => arr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

extern "system" fn rasp_init(
    _env: JNIEnv,
    _class: JClass,
) {
    // init is automatically done in JNI_OnLoad; this is a no-op placeholder
}

extern "system" fn rasp_check_root(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    detectors::check_root().raw as jint
}

extern "system" fn rasp_check_debugger(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    detectors::check_debugger().raw as jint
}
