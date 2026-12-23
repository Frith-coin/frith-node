//! Floating-point arithmetic under RandomX's four rounding modes.
//!
//! The rounding mode lives in the processor's control register. Every operation
//! that depends on it runs inside an assembly block, so the compiler cannot move
//! it across a mode change, and `Mode` restores the caller's setting when dropped.
#![allow(unsafe_code)]
use std::arch::asm;

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::asm;
    pub type State = u32;
    pub fn save() -> State {
        let mut csr = 0u32;
        // SAFETY: stores the control register into a local.
        unsafe { asm!("stmxcsr [{}]", in(reg) &mut csr, options(nostack, preserves_flags)) };
        csr
    }
    pub fn load(csr: State) {
        // SAFETY: loads a valid control word; exceptions stay masked.
        unsafe { asm!("ldmxcsr [{}]", in(reg) &csr, options(nostack, readonly, preserves_flags)) };
    }
    /// Exceptions masked, as in the reference; bits 13-14 select the rounding mode,
    /// whose encoding RandomX shares.
    pub fn with_mode(_: State, mode: u32) -> State {
        0x9FC0 | (mode << 13)
    }
    macro_rules! binary {
        ($name:ident, $ins:literal) => {
            pub fn $name(a: f64, b: f64) -> f64 {
                let mut x = a;
                // SAFETY: plain arithmetic on registers.
                unsafe {
                    asm!(concat!($ins, " {x}, {b}"), x = inout(xmm_reg) x, b = in(xmm_reg) b,
                        options(nomem, nostack, preserves_flags))
                };
                x
            }
        };
    }
    binary!(add, "addsd");
    binary!(sub, "subsd");
    binary!(mul, "mulsd");
    binary!(div, "divsd");
    pub fn sqrt(a: f64) -> f64 {
        let mut x = a;
        // SAFETY: plain arithmetic on a register.
        unsafe {
            asm!("sqrtsd {x}, {x}", x = inout(xmm_reg) x, options(nomem, nostack, preserves_flags))
        };
        x
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::asm;
    pub type State = u64;
    pub fn save() -> State {
        let fpcr: u64;
        // SAFETY: reads the floating-point control register.
        unsafe { asm!("mrs {}, fpcr", out(reg) fpcr, options(nomem, nostack, preserves_flags)) };
        fpcr
    }
    pub fn load(fpcr: State) {
        // SAFETY: writes the control register with only the rounding bits changed.
        unsafe { asm!("msr fpcr, {}", in(reg) fpcr, options(nomem, nostack, preserves_flags)) };
    }
    /// Bits 22-23: nearest, toward plus infinity, toward minus infinity, toward zero.
    pub fn with_mode(base: State, mode: u32) -> State {
        let rmode = [0u64, 2, 1, 3][mode as usize & 3];
        (base & !(3 << 22)) | (rmode << 22)
    }
    macro_rules! binary {
        ($name:ident, $ins:literal) => {
            pub fn $name(a: f64, b: f64) -> f64 {
                let mut x = a;
                // SAFETY: plain arithmetic on registers.
                unsafe {
                    asm!(concat!($ins, " {x:d}, {x:d}, {b:d}"), x = inout(vreg) x, b = in(vreg) b,
                        options(nomem, nostack, preserves_flags))
                };
                x
            }
        };
    }
    binary!(add, "fadd");
    binary!(sub, "fsub");
    binary!(mul, "fmul");
    binary!(div, "fdiv");
    pub fn sqrt(a: f64) -> f64 {
        let mut x = a;
        // SAFETY: plain arithmetic on a register.
        unsafe {
            asm!("fsqrt {x:d}, {x:d}", x = inout(vreg) x, options(nomem, nostack, preserves_flags))
        };
        x
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("RandomX rounding modes are implemented for x86-64 and AArch64 only");

pub use arch::{add, div, mul, sqrt, sub};

/// Rounding mode left by generated code.
#[cfg(target_arch = "x86_64")]
pub fn current() -> u32 {
    (arch::save() >> 13) & 3
}

/// Active rounding mode; the caller's setting returns when this is dropped.
pub struct Mode(arch::State);
impl Mode {
    pub fn enter(mode: u32) -> Self {
        let saved = arch::save();
        arch::load(arch::with_mode(saved, mode));
        Self(saved)
    }
    pub fn set(&self, mode: u32) {
        arch::load(arch::with_mode(self.0, mode));
    }
}
impl Drop for Mode {
    fn drop(&mut self) {
        arch::load(self.0);
    }
}
