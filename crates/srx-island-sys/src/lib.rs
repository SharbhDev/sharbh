//! Minimal `cdylib` C-ABI leaf exporting the 6 `srx-island` WASM policy studio functions.

use srx_island::PolicyStudio;
use std::ptr;
use std::sync::Mutex;

static STUDIO: Mutex<Option<PolicyStudio>> = Mutex::new(None);

fn with_studio<T>(fallback: T, f: impl FnOnce(&mut PolicyStudio) -> T) -> T {
    match STUDIO.lock() {
        Ok(mut guard) => match guard.as_mut() {
            Some(engine) => f(engine),
            None => fallback,
        },
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = None;
            fallback
        }
    }
}

/// Initialize the singleton policy studio engine.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn studio_init() -> u32 {
    let engine = PolicyStudio::new();
    match STUDIO.lock() {
        Ok(mut guard) => {
            *guard = Some(engine);
        }
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = Some(engine);
            STUDIO.clear_poison();
        }
    }
    1
}

/// Evaluate one policy request and return `1` (ALLOW), `2` (DENY), or `3` (REQUIRE_APPROVAL).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn studio_eval(
    principal: u32,
    action: u32,
    autonomy: u32,
    tier: u32,
    egress: u32,
    flags: u32,
) -> u32 {
    with_studio(0, |engine| {
        engine.evaluate(principal, action, autonomy, tier, egress, flags)
    })
}

/// Return a const pointer to the JSON decision receipt in WASM linear memory.
// SAFETY: Pointer stays valid until the next `studio_eval` call in single-threaded WASM.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn studio_out_ptr() -> *const u8 {
    with_studio(ptr::null(), |engine| engine.output_ptr())
}

/// Return the byte length of the JSON decision receipt.
// SAFETY: Exports a flat scalar-only C ABI symbol returning a byte length.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn studio_out_len() -> u32 {
    with_studio(0, |engine| u32::try_from(engine.output_len()).unwrap_or(0))
}

/// Return a const pointer to the UTF-8 status line in WASM linear memory.
// SAFETY: Pointer stays valid until the next `studio_eval` call in single-threaded WASM.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn studio_status_ptr() -> *const u8 {
    with_studio(ptr::null(), |engine| engine.status_ptr())
}

/// Return the byte length of the UTF-8 status line.
// SAFETY: Exports a flat scalar-only C ABI symbol returning a byte length.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn studio_status_len() -> u32 {
    with_studio(0, |engine| u32::try_from(engine.status_len()).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset_studio() {
        let mut guard = match STUDIO.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = None;
        STUDIO.clear_poison();
    }

    #[test]
    fn abi_init_eval_and_accessors() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_studio();

        assert_eq!(studio_init(), 1);
        assert_eq!(studio_eval(0, 0, 1, 2, 1, 0), 2);
        assert!(!studio_out_ptr().is_null());
        assert!(studio_out_len() > 0);
        assert!(!studio_status_ptr().is_null());
        assert!(studio_status_len() > 0);

        reset_studio();
    }

    #[test]
    fn poisoned_studio_fails_closed_until_reinit() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_studio();

        assert_eq!(studio_init(), 1);
        let caught = std::panic::catch_unwind(|| {
            let mut guard = match STUDIO.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = Some(PolicyStudio::new());
            panic!("simulated panic while holding STUDIO");
        });
        assert!(caught.is_err());
        assert!(STUDIO.is_poisoned());

        assert_eq!(studio_eval(0, 0, 1, 2, 1, 0), 0);
        assert!(studio_out_ptr().is_null());
        assert_eq!(studio_out_len(), 0);
        assert!(studio_status_ptr().is_null());
        assert_eq!(studio_status_len(), 0);

        assert_eq!(studio_init(), 1);
        assert!(!STUDIO.is_poisoned());
        assert_eq!(studio_eval(0, 0, 1, 2, 1, 0), 2);
        assert!(studio_out_len() > 0);

        reset_studio();
    }
}
