//! Minimal `cdylib` C-ABI leaf exporting the 6 `srx-flagship` WASM functions.

use srx_flagship::core::protocol as p;
use srx_flagship::{FlagshipEngine, SharbhWorld};
use std::ptr;
use std::sync::Mutex;

static ENGINE: Mutex<Option<FlagshipEngine<SharbhWorld>>> = Mutex::new(None);

fn with_engine<T>(fallback: T, f: impl FnOnce(&mut FlagshipEngine<SharbhWorld>) -> T) -> T {
    match ENGINE.lock() {
        Ok(mut guard) => guard.as_mut().map_or(fallback, f),
        Err(poisoned) => {
            *poisoned.into_inner() = None;
            fallback
        }
    }
}

/// Initialize the singleton flagship engine for `game_id` (`1 = metro`, `2 = vault`).
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_init(
    game_id: u32,
    utc_day: u32,
    width: u32,
    height: u32,
    flags: u32,
) -> u32 {
    let engine = match FlagshipEngine::new(SharbhWorld, game_id, utc_day, width, height, flags) {
        Ok(e) => e,
        Err(rc) => return rc,
    };
    match ENGINE.lock() {
        Ok(mut guard) => *guard = Some(engine),
        Err(poisoned) => {
            *poisoned.into_inner() = Some(engine);
            ENGINE.clear_poison();
        }
    }
    p::RC_OK
}

/// Resize the active viewport.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_resize(width: u32, height: u32) -> u32 {
    with_engine(p::RC_UNINIT, |engine| engine.resize(width, height))
}

/// Advance simulation by `dt_us` microseconds.
// SAFETY: Exports a flat scalar-only C ABI symbol with zero pointer arguments.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_tick(dt_us: u32) -> u32 {
    with_engine(p::RC_UNINIT, |engine| engine.tick(dt_us))
}

/// Encode the current frame command buffer and return its byte length or error code.
// SAFETY: Exports a flat scalar-only C ABI symbol returning a status/length value.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_render() -> u32 {
    with_engine(p::RC_UNINIT, |engine| {
        engine.render().unwrap_or_else(|rc| rc)
    })
}

/// Return a const pointer to the command buffer in WASM linear memory.
// SAFETY: Pointer stays valid until the next `flagship_render` call in single-threaded WASM.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_cmd_ptr() -> *const u8 {
    with_engine(ptr::null(), |e| {
        if e.cmd_bytes().is_empty() {
            ptr::null()
        } else {
            e.cmd_ptr()
        }
    })
}

/// Return a mutable pointer to the fixed 64-byte input mailbox in WASM linear memory.
// SAFETY: Pointer targets the fixed-size input array owned by the initialized engine.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn flagship_input_ptr() -> *mut u8 {
    with_engine(ptr::null_mut(), |engine| engine.input_ptr())
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn abi_rejects_invalid_game_and_initializes_metro_and_vault() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(flagship_init(99, 20_812, 960, 540, 0), p::RC_INVALID_GAME);
        for gid in [
            p::GAME_ID_METRO,
            p::GAME_ID_VAULT,
            p::GAME_ID_BREAKER,
            p::GAME_ID_TOWER,
            p::GAME_ID_PINBALL,
        ] {
            assert_eq!(flagship_init(gid, 20_812, 960, 540, 0), p::RC_OK);
            assert!(flagship_cmd_ptr().is_null());
            assert_eq!(flagship_tick(16_667), p::RC_OK);
            assert!(flagship_render() > 1_000);
            assert!(!flagship_cmd_ptr().is_null());
            assert!(!flagship_input_ptr().is_null());
        }
    }

    #[test]
    fn poisoned_engine_fails_closed_until_reinit() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            flagship_init(p::GAME_ID_METRO, 20_812, 960, 540, 0),
            p::RC_OK
        );
        let caught = std::panic::catch_unwind(|| {
            let _guard = ENGINE.lock();
            panic!("simulated engine mutex poison");
        });
        assert!(caught.is_err());
        assert!(ENGINE.is_poisoned());
        assert_eq!(flagship_tick(16_667), p::RC_UNINIT);
        assert_eq!(flagship_render(), p::RC_UNINIT);
        assert!(flagship_cmd_ptr().is_null());
        assert!(flagship_input_ptr().is_null());
        assert_eq!(
            flagship_init(p::GAME_ID_METRO, 20_812, 960, 540, 0),
            p::RC_OK
        );
        assert!(!ENGINE.is_poisoned());
        assert!(flagship_render() > 1_000);
    }
}
