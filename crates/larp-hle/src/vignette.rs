//! The title's screen-edge vignette from its time cycle
//! (`larp_game::hooks::Vignette`): the settings' `vignette`, its row of the
//! menu, or `LARP_VIGNETTE`.
//!
//! The title's postfx update asks for the time cycle's vignette once a
//! frame, with a request whose intensity the keyframe gives. While the
//! option is off that intensity is made 0 at the call ([`requesting`]):
//! the title keeps only a request above the slot's, so the slot stays the
//! empty request (no vignette) the render side resets it to each frame.
//! Switched back, the next frame's request goes through as the title made
//! it. The hook: `apps/larp` `hooks.rs` `vignette`.
//!
//! The option also covers the darkened corners while aiming and while
//! driving fast, which are exposure profiles (`SPOTMETER_aiming`,
//! `SPOTMETER_fast`), not the time cycle's vignette: the `jne` before each
//! lookup is made a `jmp` while off ([`spotmeter_sites`]).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static OFF: AtomicBool = AtomicBool::new(false);

/// The addresses of the two spotmeter `jne` (0 until the hook is placed).
static SPOT: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

/// The option's value (`crate::settings`): `true` takes the vignette away.
pub fn set_off(off: bool) {
    OFF.store(off, Ordering::Release);
    apply_spotmeter();
}

/// The two spotmeter `jne` in the mapped title (checked to be `jne` by the
/// caller), switched with the option from now on.
pub fn spotmeter_sites(sites: [usize; 2]) {
    for (slot, at) in SPOT.iter().zip(sites) {
        slot.store(at, Ordering::Release);
    }
    apply_spotmeter();
}

/// Writes `jmp` (off) or `jne` (on) at each spotmeter site: one byte, so a
/// thread running the function sees one or the other.
fn apply_spotmeter() {
    let byte = if off() { 0xEB } else { 0x75 };
    for slot in &SPOT {
        let at = slot.load(Ordering::Acquire);
        if at != 0 {
            // SAFETY: `spotmeter_sites` was given title code holding a
            // short conditional jump; only its opcode byte is changed.
            unsafe { write_code_byte(at, byte) };
        }
    }
}

#[cfg(windows)]
unsafe fn write_code_byte(at: usize, byte: u8) {
    use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READWRITE, VirtualProtect};
    let p = at as *mut u8;
    // SAFETY: the caller's mapped code.
    if unsafe { std::ptr::read_volatile(p) } == byte {
        return;
    }
    let mut old = 0;
    // SAFETY: one byte of the mapped image.
    if unsafe { VirtualProtect(p.cast(), 1, PAGE_EXECUTE_READWRITE, &mut old) } == 0 {
        tracing::warn!("vignette: could not make title+code at {at:#x} writable");
        return;
    }
    // SAFETY: writable now.
    unsafe { std::ptr::write_volatile(p, byte) };
    // SAFETY: the page's protection as it was.
    unsafe { VirtualProtect(p.cast(), 1, old, &mut old) };
}

#[cfg(not(windows))]
unsafe fn write_code_byte(_at: usize, _byte: u8) {}

pub fn off() -> bool {
    OFF.load(Ordering::Acquire)
}

/// At the time cycle's call of the title's vignette request: the request's
/// intensity, an f32 at `intensity`, is made 0 while the option is off.
///
/// # Safety
/// `intensity` is the request's intensity, writable, on the thread that
/// makes the request.
pub unsafe fn requesting(intensity: *mut f32) {
    if off() {
        // SAFETY: the caller's request.
        unsafe { intensity.write_unaligned(0.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroes_the_request_only_while_off() {
        let mut intensity = 0.3f32;
        // SAFETY: an f32 of the test's own.
        unsafe { requesting(&mut intensity) };
        assert_eq!(intensity, 0.3);
        set_off(true);
        unsafe { requesting(&mut intensity) };
        assert_eq!(intensity, 0.0);
        set_off(false);
        let mut next = 0.3f32;
        unsafe { requesting(&mut next) };
        assert_eq!(next, 0.3);
    }
}
