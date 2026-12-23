//! x86-64 code generation for SuperscalarHash and the RandomX programs.
//!
//! Generated functions use the System V calling convention on every operating
//! system. Integer registers r0-r7 live in r8-r15; the float groups f, e and a
//! live in xmm0-3, xmm4-7 and xmm8-11. Code pages are writable or executable,
//! never both.
#![allow(unsafe_code)]
use std::ffi::c_void;

#[cfg(windows)]
mod os {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        fn VirtualProtect(addr: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
        fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
        fn CreateFileMappingW(
            file: isize,
            attributes: *const c_void,
            protect: u32,
            high: u32,
            low: u32,
            name: *const u16,
        ) -> isize;
        fn MapViewOfFile(map: isize, access: u32, high: u32, low: u32, size: usize) -> *mut c_void;
        fn UnmapViewOfFile(addr: *const c_void) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    /// One region seen twice: a writable view and an executable view.
    pub fn dual(size: usize) -> Option<(*mut c_void, *mut c_void)> {
        // SAFETY: an unnamed section backed by the page file, mapped twice; the
        // handle is closed once the views, which keep the section alive, exist.
        unsafe {
            let map =
                CreateFileMappingW(-1, std::ptr::null(), 0x40, 0, size as u32, std::ptr::null());
            if map == 0 {
                return None;
            }
            let write = MapViewOfFile(map, 0x2, 0, 0, size);
            let exec = MapViewOfFile(map, 0x4 | 0x20, 0, 0, size);
            CloseHandle(map);
            if write.is_null() || exec.is_null() {
                unmap(write, exec, size);
                return None;
            }
            Some((write, exec))
        }
    }
    pub fn unmap(write: *mut c_void, exec: *mut c_void, _: usize) {
        for p in [write, exec] {
            if !p.is_null() {
                // SAFETY: a view from `dual`, unmapped once.
                unsafe { UnmapViewOfFile(p) };
            }
        }
    }
    pub fn alloc(size: usize) -> *mut c_void {
        // SAFETY: a fresh read-write mapping; null on failure.
        unsafe { VirtualAlloc(std::ptr::null_mut(), size, 0x3000, 0x04) }
    }
    pub fn protect(ptr: *mut c_void, size: usize, exec: bool) -> bool {
        let mut old = 0;
        // SAFETY: `ptr` and `size` describe a mapping from `alloc`.
        unsafe { VirtualProtect(ptr, size, if exec { 0x20 } else { 0x04 }, &mut old) != 0 }
    }
    pub fn free(ptr: *mut c_void, _: usize) {
        // SAFETY: releases a mapping from `alloc` exactly once.
        unsafe { VirtualFree(ptr, 0, 0x8000) };
    }
}
#[cfg(unix)]
mod os {
    use std::ffi::c_void;
    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            off: i64,
        ) -> *mut c_void;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        #[cfg(target_os = "linux")]
        fn syscall(number: i64, ...) -> i64;
        #[cfg(target_os = "linux")]
        fn ftruncate(fd: i32, len: i64) -> i32;
        #[cfg(target_os = "linux")]
        fn close(fd: i32) -> i32;
    }
    const ANONYMOUS: i32 = 0x20;
    fn checked(p: *mut c_void) -> *mut c_void {
        if p as isize == -1 {
            std::ptr::null_mut()
        } else {
            p
        }
    }
    /// One region seen twice: a writable view and an executable view.
    #[cfg(target_os = "linux")]
    pub fn dual(size: usize) -> Option<(*mut c_void, *mut c_void)> {
        const MEMFD_CREATE: i64 = 319;
        // SAFETY: an anonymous memory file mapped twice and then closed; the
        // mappings keep it alive.
        unsafe {
            let fd = syscall(MEMFD_CREATE, c"randomx".as_ptr(), 1u32) as i32;
            if fd < 0 {
                return None;
            }
            let ok = ftruncate(fd, size as i64) == 0;
            let write = if ok {
                checked(mmap(std::ptr::null_mut(), size, 3, 1, fd, 0))
            } else {
                std::ptr::null_mut()
            };
            let exec = if ok {
                checked(mmap(std::ptr::null_mut(), size, 5, 1, fd, 0))
            } else {
                std::ptr::null_mut()
            };
            close(fd);
            if write.is_null() || exec.is_null() {
                unmap(write, exec, size);
                return None;
            }
            Some((write, exec))
        }
    }
    #[cfg(not(target_os = "linux"))]
    pub fn dual(_: usize) -> Option<(*mut c_void, *mut c_void)> {
        None
    }
    pub fn unmap(write: *mut c_void, exec: *mut c_void, size: usize) {
        for p in [write, exec] {
            if !p.is_null() {
                // SAFETY: a mapping from `dual`, unmapped once.
                unsafe { munmap(p, size) };
            }
        }
    }
    pub fn alloc(size: usize) -> *mut c_void {
        // SAFETY: a fresh private read-write mapping.
        checked(unsafe { mmap(std::ptr::null_mut(), size, 3, 2 | ANONYMOUS, -1, 0) })
    }
    pub fn protect(ptr: *mut c_void, size: usize, exec: bool) -> bool {
        // SAFETY: `ptr` and `size` describe a mapping from `alloc`.
        unsafe { mprotect(ptr, size, if exec { 5 } else { 3 }) == 0 }
    }
    pub fn free(ptr: *mut c_void, size: usize) {
        // SAFETY: releases a mapping from `alloc` exactly once.
        unsafe { munmap(ptr, size) };
    }
}

/// Drops instructions fetched before new code was written. Intel requires this when code is
/// written through a different address than it runs at, and on each thread that runs code
/// written by another. CPUID serializes on every x86-64 processor.
pub fn serialize() {
    std::hint::black_box(std::arch::x86_64::__cpuid(0));
}

/// A region of machine code. Where the system allows, the same memory is mapped
/// twice, once writable and once executable, so rewriting needs no protection
/// change (which stalls every thread of the process). Otherwise one mapping
/// switches between writable and executable.
pub struct Code {
    ptr: *mut c_void,
    /// The writable view, when mapped twice.
    view: Option<*mut c_void>,
    size: usize,
}
// SAFETY: the region is only written through `&mut self` and is otherwise
// executable memory, which any thread may run.
unsafe impl Send for Code {}
// SAFETY: as above.
unsafe impl Sync for Code {}
impl Code {
    pub fn new(size: usize) -> Option<Self> {
        if let Some((write, exec)) = os::dual(size) {
            return Some(Self {
                ptr: exec,
                view: Some(write),
                size,
            });
        }
        let ptr = os::alloc(size);
        (!ptr.is_null() && os::protect(ptr, size, true)).then_some(Self {
            ptr,
            view: None,
            size,
        })
    }
    /// Replaces the code; `bytes` must be complete functions.
    pub fn write(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.size {
            return false;
        }
        let target = match self.view {
            Some(view) => view,
            None if os::protect(self.ptr, self.size, false) => self.ptr,
            None => return false,
        };
        // SAFETY: `target` is writable and at least `bytes.len()` long.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), target.cast(), bytes.len()) };
        let ready = self.view.is_some() || os::protect(self.ptr, self.size, true);
        serialize();
        ready
    }
    fn at(&self, offset: usize) -> *const c_void {
        // SAFETY: callers pass offsets inside the written code.
        unsafe { self.ptr.cast::<u8>().add(offset).cast() }
    }
    /// Runs a SuperscalarHash function written at `offset` on eight registers.
    pub fn superscalar(&self, offset: usize, r: &mut [u64; 8]) {
        // SAFETY: `offset` starts a function from `superscalar` below, which reads
        // and writes exactly eight words at its argument.
        unsafe {
            let f: extern "sysv64" fn(*mut u64) = std::mem::transmute(self.at(offset));
            f(r.as_mut_ptr());
        }
    }
    /// Runs all iterations of a program written by `program` with a dataset.
    pub fn full(&self, state: &mut crate::vm::State, scratchpad: &mut [u64], dataset: *const u8) {
        assert_eq!(scratchpad.len() * 8, crate::vm::SCRATCHPAD);
        // SAFETY: as for `program`; `dataset` points into the full dataset at the
        // program's offset, and reads stay within the dataset's base size beyond it.
        unsafe {
            let f: extern "sysv64" fn(*mut crate::vm::State, *mut u64, *const u8) =
                std::mem::transmute(self.at(0));
            f(state, scratchpad.as_mut_ptr(), dataset);
        }
    }
    /// Runs one iteration of a program written by `program` below.
    pub fn program(&self, state: &mut crate::vm::State, scratchpad: &mut [u64]) {
        assert_eq!(scratchpad.len() * 8, crate::vm::SCRATCHPAD);
        // SAFETY: the code reads and writes `state` within its layout and the
        // scratchpad only at offsets masked to its 2 MiB.
        unsafe {
            let f: extern "sysv64" fn(*mut crate::vm::State, *mut u64) =
                std::mem::transmute(self.at(0));
            f(state, scratchpad.as_mut_ptr());
        }
    }
}
impl Drop for Code {
    fn drop(&mut self) {
        match self.view {
            Some(view) => os::unmap(view, self.ptr, self.size),
            None => os::free(self.ptr, self.size),
        }
    }
}

const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RSI: u8 = 6;
const RDI: u8 = 7;
const SCRATCH: u8 = 15;

/// An operand in the r/m field.
#[derive(Clone, Copy)]
pub enum Rm {
    Reg(u8),
    /// `[base + disp32]`.
    Disp(u8, u32),
    /// `[rsi + rcx]`: the scratchpad at a computed address.
    Scratch,
    /// `[base + index + disp32]`.
    Index(u8, u8, u32),
}

#[derive(Default)]
pub struct Asm(pub Vec<u8>);
impl Asm {
    fn b(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
    fn d(&mut self, x: u32) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    /// One instruction: optional prefix, REX, opcode, ModRM and the rest.
    pub fn ins(&mut self, prefix: Option<u8>, w: bool, op: &[u8], reg: u8, rm: Rm) {
        if let Some(p) = prefix {
            self.0.push(p);
        }
        let (base, index) = match rm {
            Rm::Reg(r) | Rm::Disp(r, _) => (r, 0),
            Rm::Scratch => (RSI, RCX),
            Rm::Index(b, i, _) => (b, i),
        };
        let rex = 0x40 | (u8::from(w) << 3) | ((reg >> 3) << 2) | ((index >> 3) << 1) | (base >> 3);
        if rex != 0x40 {
            self.0.push(rex);
        }
        self.b(op);
        let reg = (reg & 7) << 3;
        match rm {
            Rm::Reg(r) => self.0.push(0xC0 | reg | (r & 7)),
            Rm::Disp(r, disp) => {
                self.0.push(0x80 | reg | (r & 7));
                if r & 7 == 4 {
                    self.0.push(0x24);
                }
                self.d(disp);
            }
            Rm::Scratch => self.b(&[0x04 | reg, 0x0E]),
            Rm::Index(b, i, disp) => {
                self.b(&[0x84 | reg, ((i & 7) << 3) | (b & 7)]);
                self.d(disp);
            }
        }
    }
    fn imm(&mut self, x: u32) {
        self.d(x);
    }
    fn push_saved(&mut self) {
        self.b(&[0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]);
    }
    fn pop_saved(&mut self) {
        self.b(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0xC3]);
    }
    fn load_r(&mut self, base: u8) {
        for i in 0..8 {
            self.ins(None, true, &[0x8B], 8 + i, Rm::Disp(base, 8 * u32::from(i)));
        }
    }
    fn store_r(&mut self, base: u8) {
        for i in 0..8 {
            self.ins(None, true, &[0x89], 8 + i, Rm::Disp(base, 8 * u32::from(i)));
        }
    }
    /// `mov rax, D; mul/imul S; mov D, rdx`.
    fn mulh(&mut self, d: u8, src: Rm, signed: bool) {
        self.ins(None, true, &[0x89], d, Rm::Reg(RAX));
        self.ins(None, true, &[0xF7], if signed { 5 } else { 4 }, src);
        self.ins(None, true, &[0x89], RDX, Rm::Reg(d));
    }
}

/// SuperscalarHash program as a function of eight registers.
pub fn superscalar(asm: &mut Asm, ops: &[(u8, u8, u8, u64)]) {
    asm.push_saved();
    asm.load_r(RDI);
    for &(kind, dst, src, value) in ops {
        let (d, s) = (8 + dst, 8 + src);
        match kind {
            0 => asm.ins(None, true, &[0x29], s, Rm::Reg(d)),
            1 => asm.ins(None, true, &[0x31], s, Rm::Reg(d)),
            2 => {
                // lea D, [D + S * 2^shift]; the destination is never r13.
                asm.b(&[
                    0x4F,
                    0x8D,
                    ((d & 7) << 3) | 4,
                    ((value as u8) << 6) | ((s & 7) << 3) | (d & 7),
                ]);
            }
            3 => asm.ins(None, true, &[0x0F, 0xAF], d, Rm::Reg(s)),
            4 => {
                asm.ins(None, true, &[0xC1], 1, Rm::Reg(d));
                asm.0.push(value as u8);
            }
            5 | 7 | 9 => {
                asm.ins(None, true, &[0x81], 0, Rm::Reg(d));
                asm.imm(value as u32);
            }
            6 | 8 | 10 => {
                asm.ins(None, true, &[0x81], 6, Rm::Reg(d));
                asm.imm(value as u32);
            }
            11 | 12 => asm.mulh(d, Rm::Reg(s), kind == 12),
            _ => {
                asm.b(&[0x48, 0xB8]);
                asm.b(&value.to_le_bytes());
                asm.ins(None, true, &[0x0F, 0xAF], d, Rm::Reg(RAX));
            }
        }
    }
    asm.store_r(RDI);
    asm.pop_saved();
}

/// Offsets of the virtual machine state, as `vm::State` lays it out.
pub struct Layout {
    pub f: u32,
    pub e: u32,
    pub a: u32,
    pub mantissa: u32,
    pub emask: u32,
    pub scale: u32,
    pub tmp: u32,
    /// mx, ma, and the two scratchpad addresses of the current iteration.
    pub addr: u32,
}

/// A program operand for code generation: (kind, dst, src, shift, target, mask, imm).
pub type Op = (u8, u8, u8, u8, i16, u32, u64);

/// A RandomX program. With `full`, the registers read for scratchpad and dataset
/// addresses, the code runs all 2048 iterations against the dataset; otherwise it
/// runs one iteration. Kinds follow `vm::K`'s order.
pub fn program(asm: &mut Asm, ops: &[Op], l: &Layout, full: Option<[u8; 4]>) {
    asm.push_saved();
    if full.is_some() {
        // push rbx; push rbp; mov rbp, rdx; mov ebx, 2048
        asm.b(&[0x53, 0x55, 0x48, 0x89, 0xD5, 0xBB]);
        asm.imm(2048);
    }
    asm.load_r(RDI);
    for i in 0..8u8 {
        let off = if i < 4 { l.f } else { l.e } + 16 * u32::from(i % 4);
        asm.ins(Some(0x66), false, &[0x0F, 0x10], i, Rm::Disp(RDI, off));
    }
    for i in 0..4u8 {
        asm.ins(
            Some(0x66),
            false,
            &[0x0F, 0x10],
            8 + i,
            Rm::Disp(RDI, l.a + 16 * u32::from(i)),
        );
    }
    for (x, off) in [(12, l.mantissa), (13, l.emask), (14, l.scale)] {
        asm.ins(Some(0x66), false, &[0x0F, 0x10], x, Rm::Disp(RDI, off));
    }
    let top = asm.0.len();
    if let Some(read) = full {
        head(asm, l, read);
    }
    let mut starts = Vec::with_capacity(ops.len());
    for &(kind, dst, src, shift, target, mask, imm) in ops {
        starts.push(asm.0.len());
        let (d, s) = (8 + dst, 8 + src);
        // Memory operand: `[rsi + ((S + imm) & mask)]`, or a fixed address when the
        // source is the zero register.
        let mem = |asm: &mut Asm| -> Rm {
            if src == 8 {
                return Rm::Disp(RSI, imm as u32 & mask);
            }
            asm.ins(None, false, &[0x8D], RCX, Rm::Disp(s, imm as u32));
            asm.ins(None, false, &[0x81], 4, Rm::Reg(RCX));
            asm.imm(mask);
            Rm::Scratch
        };
        let (fd, ed, a) = (dst, 4 + dst, 8 + src);
        match kind {
            0 => {
                let disp = imm != 0 || dst == 5;
                asm.b(&[
                    0x4F,
                    0x8D,
                    (if disp { 0x80 } else { 0 }) | ((d & 7) << 3) | 4,
                ]);
                asm.0.push((shift << 6) | ((s & 7) << 3) | (d & 7));
                if disp {
                    asm.imm(imm as u32);
                }
            }
            1 => {
                let m = mem(asm);
                asm.ins(None, true, &[0x03], d, m);
            }
            2 => asm.ins(None, true, &[0x29], s, Rm::Reg(d)),
            3 => {
                asm.ins(None, true, &[0x81], 5, Rm::Reg(d));
                asm.imm(imm as u32);
            }
            4 => {
                let m = mem(asm);
                asm.ins(None, true, &[0x2B], d, m);
            }
            5 => asm.ins(None, true, &[0x0F, 0xAF], d, Rm::Reg(s)),
            6 => {
                if imm as i32 as i64 as u64 == imm {
                    asm.ins(None, true, &[0x69], d, Rm::Reg(d));
                    asm.imm(imm as u32);
                } else {
                    asm.b(&[0x48, 0xB8]);
                    asm.b(&imm.to_le_bytes());
                    asm.ins(None, true, &[0x0F, 0xAF], d, Rm::Reg(RAX));
                }
            }
            7 => {
                let m = mem(asm);
                asm.ins(None, true, &[0x0F, 0xAF], d, m);
            }
            8 => asm.mulh(d, Rm::Reg(s), false),
            9 => {
                let m = mem(asm);
                asm.mulh(d, m, false);
            }
            10 => asm.mulh(d, Rm::Reg(s), true),
            11 => {
                let m = mem(asm);
                asm.mulh(d, m, true);
            }
            12 => asm.ins(None, true, &[0xF7], 3, Rm::Reg(d)),
            13 => asm.ins(None, true, &[0x31], s, Rm::Reg(d)),
            14 => {
                asm.ins(None, true, &[0x81], 6, Rm::Reg(d));
                asm.imm(imm as u32);
            }
            15 => {
                let m = mem(asm);
                asm.ins(None, true, &[0x33], d, m);
            }
            16 | 18 => {
                asm.ins(None, false, &[0x89], s, Rm::Reg(RCX));
                asm.ins(
                    None,
                    true,
                    &[0xD3],
                    if kind == 16 { 1 } else { 0 },
                    Rm::Reg(d),
                );
            }
            17 | 19 => {
                asm.ins(
                    None,
                    true,
                    &[0xC1],
                    if kind == 17 { 1 } else { 0 },
                    Rm::Reg(d),
                );
                asm.0.push((imm & 63) as u8);
            }
            20 => asm.ins(None, true, &[0x87], s, Rm::Reg(d)),
            21 => {
                asm.ins(Some(0x66), false, &[0x0F, 0xC6], dst, Rm::Reg(dst));
                asm.0.push(1);
            }
            22 | 24 => asm.ins(
                Some(0x66),
                false,
                &[0x0F, if kind == 22 { 0x58 } else { 0x5C }],
                fd,
                Rm::Reg(a % 4 + 8),
            ),
            23 | 25 | 28 => {
                let m = mem(asm);
                asm.ins(Some(0xF3), false, &[0x0F, 0xE6], SCRATCH, m);
                if kind == 28 {
                    asm.ins(None, false, &[0x0F, 0x54], SCRATCH, Rm::Reg(12));
                    asm.ins(None, false, &[0x0F, 0x56], SCRATCH, Rm::Reg(13));
                    asm.ins(Some(0x66), false, &[0x0F, 0x5E], ed, Rm::Reg(SCRATCH));
                } else {
                    let op = if kind == 23 { 0x58 } else { 0x5C };
                    asm.ins(Some(0x66), false, &[0x0F, op], fd, Rm::Reg(SCRATCH));
                }
            }
            26 => asm.ins(None, false, &[0x0F, 0x57], fd, Rm::Reg(14)),
            27 => asm.ins(Some(0x66), false, &[0x0F, 0x59], ed, Rm::Reg(src % 4 + 8)),
            29 => asm.ins(Some(0x66), false, &[0x0F, 0x51], ed, Rm::Reg(ed)),
            30 => {
                asm.ins(None, true, &[0x81], 0, Rm::Reg(d));
                asm.imm(imm as u32);
                asm.ins(None, true, &[0xF7], 0, Rm::Reg(d));
                asm.imm(mask);
                let to = starts.get((target + 1) as usize).copied().unwrap_or(0);
                let to = if target < 0 { starts[0] } else { to };
                asm.b(&[0x0F, 0x84]);
                let rel = to as i64 - (asm.0.len() as i64 + 4);
                asm.imm(rel as i32 as u32);
            }
            31 => {
                asm.ins(None, true, &[0x89], s, Rm::Reg(RAX));
                if imm != 0 {
                    asm.b(&[0x48, 0xC1, 0xC8, imm as u8]);
                }
                asm.b(&[0x83, 0xE0, 0x03, 0xC1, 0xE0, 0x0D, 0x0D]);
                asm.imm(0x9FC0);
                asm.ins(None, false, &[0x89], RAX, Rm::Disp(RDI, l.tmp));
                asm.ins(None, false, &[0x0F, 0xAE], 2, Rm::Disp(RDI, l.tmp));
            }
            32 => {
                asm.ins(None, false, &[0x8D], RCX, Rm::Disp(d, imm as u32));
                asm.ins(None, false, &[0x81], 4, Rm::Reg(RCX));
                asm.imm(mask);
                asm.ins(None, true, &[0x89], s, Rm::Scratch);
            }
            _ => {}
        }
    }
    if let Some(read) = full {
        tail(asm, l, read);
        // dec ebx; jnz top
        asm.b(&[0xFF, 0xCB, 0x0F, 0x85]);
        let rel = top as i64 - (asm.0.len() as i64 + 4);
        asm.imm(rel as i32 as u32);
    }
    asm.store_r(RDI);
    for i in 0..8u8 {
        let off = if i < 4 { l.f } else { l.e } + 16 * u32::from(i % 4);
        asm.ins(Some(0x66), false, &[0x0F, 0x11], i, Rm::Disp(RDI, off));
    }
    if full.is_some() {
        asm.b(&[0x5D, 0x5B]);
    }
    asm.pop_saved();
}

const MX: u32 = 0;
const MA: u32 = 4;
const SP0: u32 = 8;
const SP1: u32 = 12;

/// Start of an iteration: scratchpad addresses, then registers from the scratchpad.
fn head(asm: &mut Asm, l: &Layout, read: [u8; 4]) {
    asm.ins(None, true, &[0x89], 8 + read[0], Rm::Reg(RAX));
    asm.ins(None, true, &[0x31], 8 + read[1], Rm::Reg(RAX));
    asm.ins(None, true, &[0x89], RAX, Rm::Reg(RDX));
    asm.b(&[0x48, 0xC1, 0xEA, 0x20]);
    for (reg, slot) in [(RAX, SP0), (RDX, SP1)] {
        asm.ins(None, false, &[0x33], reg, Rm::Disp(RDI, l.addr + slot));
        asm.ins(None, false, &[0x81], 4, Rm::Reg(reg));
        asm.imm(crate::vm::L3_LINE);
        asm.ins(None, false, &[0x89], reg, Rm::Disp(RDI, l.addr + slot));
    }
    for i in 0..8u8 {
        asm.ins(
            None,
            true,
            &[0x33],
            8 + i,
            Rm::Index(RSI, RAX, 8 * u32::from(i)),
        );
    }
    for i in 0..8u8 {
        asm.ins(
            Some(0xF3),
            false,
            &[0x0F, 0xE6],
            i,
            Rm::Index(RSI, RDX, 8 * u32::from(i)),
        );
        if i >= 4 {
            asm.ins(None, false, &[0x0F, 0x54], i, Rm::Reg(12));
            asm.ins(None, false, &[0x0F, 0x56], i, Rm::Reg(13));
        }
    }
}

/// End of an iteration: dataset read, then registers back to the scratchpad.
fn tail(asm: &mut Asm, l: &Layout, read: [u8; 4]) {
    asm.ins(None, true, &[0x89], 8 + read[2], Rm::Reg(RAX));
    asm.ins(None, true, &[0x31], 8 + read[3], Rm::Reg(RAX));
    asm.ins(None, false, &[0x33], RAX, Rm::Disp(RDI, l.addr + MX));
    asm.ins(None, false, &[0x81], 4, Rm::Reg(RAX));
    asm.imm(crate::vm::LINE_ALIGN);
    asm.ins(None, false, &[0x0F, 0x18], 0, Rm::Index(5, RAX, 0));
    asm.ins(None, false, &[0x8B], RCX, Rm::Disp(RDI, l.addr + MA));
    for i in 0..8u8 {
        asm.ins(
            None,
            true,
            &[0x33],
            8 + i,
            Rm::Index(5, RCX, 8 * u32::from(i)),
        );
    }
    asm.ins(None, false, &[0x89], RAX, Rm::Disp(RDI, l.addr + MA));
    asm.ins(None, false, &[0x89], RCX, Rm::Disp(RDI, l.addr + MX));
    asm.ins(None, false, &[0x8B], RDX, Rm::Disp(RDI, l.addr + SP1));
    for i in 0..8u8 {
        asm.ins(
            None,
            true,
            &[0x89],
            8 + i,
            Rm::Index(RSI, RDX, 8 * u32::from(i)),
        );
    }
    asm.ins(None, false, &[0x8B], RAX, Rm::Disp(RDI, l.addr + SP0));
    for i in 0..4u8 {
        asm.ins(Some(0x66), false, &[0x0F, 0x57], i, Rm::Reg(4 + i));
        asm.ins(
            Some(0x66),
            false,
            &[0x0F, 0x11],
            i,
            Rm::Index(RSI, RAX, 16 * u32::from(i)),
        );
    }
    for slot in [SP0, SP1] {
        asm.ins(None, false, &[0xC7], 0, Rm::Disp(RDI, l.addr + slot));
        asm.imm(0);
    }
}

#[cfg(test)]
mod timing {
    #[test]
    #[ignore = "timing only"]
    fn rewriting_code() {
        let mut code = super::Code::new(64 * 1024).unwrap();
        let bytes = vec![0xC3u8; 6000];
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            assert!(code.write(&bytes));
        }
        eprintln!("write: {:.1} us", t.elapsed().as_secs_f64() / 1000.0 * 1e6);
    }
}
