//! Windows x64 floating-point control: the public FLOAT.H masks are
//! translated to MXCSR. Changes are per thread, saved by the scheduler.
use super::*;

const EM: u32 = 0x0008_001f;
const DENORMAL: u32 = 0x0008_0000;
const RC: u32 = 0x300;
const DN: u32 = 0x0300_0000;
const MAP: [(u32, u32); 6] = [(0x10, 0), (DENORMAL, 1), (8, 2), (4, 3), (2, 4), (1, 5)];

fn mxcsr() -> u32 {
    let mut v = 0u32;
    // SAFETY: writes four bytes to this local; SSE2 is mandatory on x64.
    unsafe { core::arch::asm!("stmxcsr [{p}]", p = in(reg) &mut v, options(nostack, preserves_flags)) };
    v
}

fn set_mxcsr(v: u32) {
    // SAFETY: callers preserve reserved bits and change only MXCSR fields.
    unsafe { core::arch::asm!("ldmxcsr [{p}]", p = in(reg) &v, options(nostack, preserves_flags)) };
}

fn control(v: u32) -> u32 {
    let mut c = (v >> 5) & RC;
    for (public, bit) in MAP {
        if v & (1 << (bit + 7)) != 0 {
            c |= public;
        }
    }
    // _DN_FLUSH, _DN_FLUSH_OPERANDS_SAVE_RESULTS, _DN_SAVE_OPERANDS_FLUSH_RESULTS.
    c | match (v & (1 << 6) != 0, v & (1 << 15) != 0) {
        (true, true) => 0x0100_0000,
        (true, false) => 0x0200_0000,
        (false, true) => 0x0300_0000,
        _ => 0,
    }
}

fn update(new: u32, mask: u32) -> u32 {
    let mut v = mxcsr();
    let c = (control(v) & !mask) | (new & mask);
    v = (v & !(3 << 13)) | ((c & RC) << 5);
    for (public, bit) in MAP {
        if mask & public != 0 {
            v = (v & !(1 << (bit + 7))) | (u32::from(c & public != 0) << (bit + 7));
        }
    }
    if mask & DN != 0 {
        v &= !((1 << 6) | (1 << 15));
        v |= match c & DN {
            0x0100_0000 => (1 << 6) | (1 << 15),
            0x0200_0000 => 1 << 6,
            0x0300_0000 => 1 << 15,
            _ => 0,
        };
    }
    set_mxcsr(v);
    control(v)
}

extern "win64" fn _control87(new: u32, mask: u32) -> u32 {
    update(new, mask & (EM | RC | DN))
}

extern "win64" fn _controlfp(new: u32, mask: u32) -> u32 {
    _control87(new, mask & !DENORMAL)
}

extern "win64" fn _controlfp_s(out: *mut u32, new: u32, mask: u32) -> i32 {
    // The Windows release CRT accepts (and ignores) x87 precision and
    // infinity bits on x64; genuinely unknown bits still fail validation.
    if new & mask & !(EM | RC | DN | 0x0007_0000) != 0 {
        if !out.is_null() {
            // SAFETY: optional output belongs to the caller.
            unsafe { *out = control(mxcsr()) };
        }
        return invalid(EINVAL, EINVAL);
    }
    let c = _controlfp(new, mask);
    if !out.is_null() {
        // SAFETY: optional output belongs to the caller.
        unsafe { *out = c };
    }
    0
}

extern "win64" fn fegetround() -> i32 {
    ((mxcsr() >> 5) & RC) as i32
}

extern "win64" fn fesetround(mode: i32) -> i32 {
    if mode < 0 || mode as u32 & !RC != 0 {
        return 1;
    }
    update(mode as u32, RC);
    0
}

extern "win64" fn _statusfp() -> u32 {
    let v = mxcsr();
    MAP.iter().fold(0, |r, &(public, bit)| r | if v & (1 << bit) != 0 { public } else { 0 })
}

extern "win64" fn _clearfp() -> u32 {
    let old = _statusfp();
    set_mxcsr(mxcsr() & !0x3f);
    old
}

extern "win64" fn _fpreset() {
    set_mxcsr(0x1f80);
}

// ---- C99 fenv interface --------------------------------------------------------------

#[repr(C)]
struct Fenv {
    ctl: u32,
    stat: u32,
}

fn fe_to_mx(bits: u32) -> u32 {
    let mut m = 0u32;
    for (public, bit) in MAP {
        if bits & public != 0 {
            m |= 1 << bit;
        }
    }
    m
}

fn mx_to_fe(bits: u32) -> u32 {
    let mut f = 0u32;
    for (public, bit) in MAP {
        if bits & (1 << bit) != 0 {
            f |= public;
        }
    }
    f
}

fn read_env(p: *const Fenv) -> Option<(u32, u32)> {
    if p.is_null() {
        return None;
    }
    // SAFETY: caller's fenv_t.
    let e = unsafe { core::ptr::read_unaligned(p) };
    Some((e.ctl, e.stat))
}

extern "win64" fn fetestexcept(except: i32) -> i32 {
    let fl = mx_to_fe(mxcsr() & 0x3f);
    (fl & except as u32) as i32
}

extern "win64" fn feclearexcept(except: i32) -> i32 {
    let clear = fe_to_mx(except as u32) & 0x3f;
    set_mxcsr(mxcsr() & !clear);
    0
}

extern "win64" fn feraiseexcept(except: i32) -> i32 {
    let set = fe_to_mx(except as u32) & 0x3f;
    set_mxcsr(mxcsr() | set);
    0
}

extern "win64" fn fegetexceptflag(out: *mut u32, except: i32) -> i32 {
    if out.is_null() {
        return -1;
    }
    let fl = mx_to_fe(mxcsr() & 0x3f) & except as u32;
    // SAFETY: caller's flag output.
    unsafe { core::ptr::write_unaligned(out, fl) };
    0
}

extern "win64" fn fesetexceptflag(flags: *const u32, except: i32) -> i32 {
    if flags.is_null() {
        return -1;
    }
    // SAFETY: caller's flag input.
    let v = unsafe { core::ptr::read_unaligned(flags) };
    let mask = fe_to_mx(except as u32) & 0x3f;
    let bits = fe_to_mx(v) & mask;
    set_mxcsr((mxcsr() & !mask) | bits);
    0
}

extern "win64" fn fegetenv(out: *mut Fenv) -> i32 {
    if out.is_null() {
        return -1;
    }
    let v = mxcsr();
    // SAFETY: caller's fenv_t.
    unsafe { core::ptr::write_unaligned(out, Fenv { ctl: v & !0x3f, stat: v & 0x3f }) };
    0
}

extern "win64" fn fesetenv(env: *const Fenv) -> i32 {
    match read_env(env) {
        None => set_mxcsr(0x1f80),
        Some((ctl, stat)) => set_mxcsr((ctl & !0x3f) | (stat & 0x3f)),
    }
    0
}

extern "win64" fn feholdexcept(out: *mut Fenv) -> i32 {
    if out.is_null() {
        return -1;
    }
    let v = mxcsr();
    // SAFETY: caller's fenv_t.
    unsafe { core::ptr::write_unaligned(out, Fenv { ctl: v & !0x3f, stat: v & 0x3f }) };
    // Mask all exceptions and clear the raised flags, keeping rounding and
    // flush-to-zero controls.
    set_mxcsr((v & !0x3f) | 0x1f80);
    0
}

extern "win64" fn feupdateenv(env: *const Fenv) -> i32 {
    let raised = mxcsr() & 0x3f;
    match read_env(env) {
        None => set_mxcsr(0x1f80 | raised),
        Some((ctl, stat)) => set_mxcsr((ctl & !0x3f) | ((stat & 0x3f) | raised)),
    }
    0
}

static FMA3_ENABLE: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

extern "win64" fn _get_FMA3_enable() -> i32 {
    FMA3_ENABLE.load(Ordering::SeqCst)
}

extern "win64" fn _set_FMA3_enable(enable: i32) -> i32 {
    FMA3_ENABLE.swap((enable != 0) as i32, Ordering::SeqCst)
}

extern "win64" fn _set_controlfp(new: u32, mask: u32) {
    let _ = _controlfp(new, mask);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_and_exception_flags() {
        _fpreset();
        assert_eq!(fegetround(), 0);
        assert_eq!(fesetround(0x200), 0);
        assert_eq!(fegetround(), 0x200);
        assert_ne!(fesetround(1), 0);
        assert_eq!(fegetround(), 0x200);
        _fpreset();

        set_mxcsr(mxcsr() | 0x1);
        assert_eq!(fetestexcept(0x10), 0x10);
        assert_eq!(feclearexcept(0x10), 0);
        assert_eq!(fetestexcept(0x10), 0);

        let mut fl = 0u32;
        set_mxcsr(mxcsr() | 0x4); // divide by zero
        assert_eq!(fegetexceptflag(&mut fl, 0xffff), 0);
        assert_ne!(fl & 0x8, 0);
        assert_eq!(feclearexcept(0xffff), 0);
        assert_eq!(fesetexceptflag(&fl, 0xffff), 0);
        assert_ne!(fetestexcept(0x8), 0);
        _fpreset();

        let mut env = Fenv { ctl: 0, stat: 0 };
        assert_eq!(fegetenv(&mut env), 0);
        assert_eq!(feholdexcept(&mut env), 0);
        set_mxcsr(mxcsr() | (1 << 4)); // underflow status bit
        assert_eq!(feupdateenv(&env), 0);
        assert_ne!(fetestexcept(0x2), 0);
        assert_eq!(fesetenv(core::ptr::null()), 0);
        assert_eq!(fetestexcept(0xffff), 0);
        _fpreset();
    }
}

pub fn exports() -> Vec<(&'static str, u64)> {
    export_table![
        _control87,
        _controlfp,
        _controlfp_s,
        fegetround,
        fesetround,
        _statusfp,
        _clearfp,
        _fpreset,
        fetestexcept,
        feclearexcept,
        feraiseexcept,
        fegetexceptflag,
        fesetexceptflag,
        fegetenv,
        fesetenv,
        feholdexcept,
        feupdateenv,
        _set_controlfp,
        _get_FMA3_enable,
        _set_FMA3_enable,
    ]
}
