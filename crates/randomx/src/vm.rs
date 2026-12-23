//! The RandomX virtual machine: program generation and an interpreter.
//!
//! Ported from the RandomX reference implementation; see `LICENSE-RandomX`.
use crate::{Memory, aes, blake2b, fpu};

const PROGRAM_SIZE: usize = 256;
const ITERATIONS: usize = 2048;
const PROGRAMS: usize = 8;
pub(crate) const SCRATCHPAD: usize = 2 * 1024 * 1024;
const L1: u32 = (16384 / 8 - 1) * 8;
const L2: u32 = (262144 / 8 - 1) * 8;
const L3: u32 = (SCRATCHPAD as u32 / 8 - 1) * 8;
pub(crate) const L3_LINE: u32 = (SCRATCHPAD as u32 / 64 - 1) * 64;
pub(crate) const LINE_ALIGN: u32 = (crate::DATASET_BASE as u32 - 1) & !63;
const EXTRA_ITEMS: u64 = crate::DATASET_EXTRA / 64;
const MANTISSA: u64 = (1 << 52) - 1;
const DYNAMIC_MANTISSA: u64 = (1 << 56) - 1;
const SCALE: u64 = 0x80F0_0000_0000_0000;
const ZERO: usize = 8;

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
enum K {
    IaddRs,
    IaddM,
    IsubR,
    IsubI,
    IsubM,
    ImulR,
    ImulI,
    ImulM,
    ImulhR,
    ImulhM,
    IsmulhR,
    IsmulhM,
    InegR,
    IxorR,
    IxorI,
    IxorM,
    IrorR,
    IrorI,
    IrolR,
    IrolI,
    IswapR,
    FswapR,
    FaddR,
    FaddM,
    FsubR,
    FsubM,
    FscalR,
    FmulR,
    FdivM,
    FsqrtR,
    Cbranch,
    Cfround,
    Istore,
    Nop,
}

/// Instruction frequencies out of 256, in opcode order.
const FREQUENCIES: [(u8, usize); 29] = [
    (16, 0),
    (7, 1),
    (16, 2),
    (7, 3),
    (16, 4),
    (4, 5),
    (4, 6),
    (1, 7),
    (4, 8),
    (1, 9),
    (8, 10),
    (2, 11),
    (15, 12),
    (5, 13),
    (8, 14),
    (2, 15),
    (4, 16),
    (4, 17),
    (16, 18),
    (5, 19),
    (16, 20),
    (5, 21),
    (6, 22),
    (32, 23),
    (4, 24),
    (6, 25),
    (25, 26),
    (1, 27),
    (16, 28),
];
/// Instruction type number for each opcode byte.
const TYPES: [u8; 256] = {
    let mut t = [0u8; 256];
    let (mut i, mut at) = (0, 0);
    while i < FREQUENCIES.len() {
        let mut n = 0;
        while n < FREQUENCIES[i].0 {
            t[at] = FREQUENCIES[i].1 as u8;
            at += 1;
            n += 1;
        }
        i += 1;
    }
    assert!(at == 256);
    t
};

#[derive(Clone, Copy)]
struct Op {
    kind: K,
    dst: u8,
    src: u8,
    shift: u8,
    target: i16,
    mask: u32,
    imm: u64,
}

struct Program {
    entropy: [u64; 16],
    ops: [Op; PROGRAM_SIZE],
}

fn sext(x: u32) -> u64 {
    x as i32 as i64 as u64
}
fn cvt(v: u64) -> [f64; 2] {
    [
        f64::from(v as u32 as i32),
        f64::from((v >> 32) as u32 as i32),
    ]
}
fn bits(x: [f64; 2]) -> [u64; 2] {
    [x[0].to_bits(), x[1].to_bits()]
}
fn from_bits(x: [u64; 2]) -> [f64; 2] {
    [f64::from_bits(x[0]), f64::from_bits(x[1])]
}

impl Program {
    fn generate(keys: &aes::Keys, seed: &[u8; 64]) -> Self {
        let mut buf = [0u8; 128 + 8 * PROGRAM_SIZE];
        aes::fill4(keys, seed, &mut buf);
        let entropy = std::array::from_fn(|i| {
            u64::from_le_bytes(buf[8 * i..8 * i + 8].try_into().expect("8 bytes"))
        });
        let mut usage = [-1i16; 8];
        let ops = std::array::from_fn(|i| {
            let b = &buf[128 + 8 * i..136 + 8 * i];
            let imm = u32::from_le_bytes(b[4..8].try_into().expect("4 bytes"));
            compile(i as i16, b[0], b[1], b[2], b[3], imm, &mut usage)
        });
        Self { entropy, ops }
    }
}

fn compile(i: i16, opcode: u8, d: u8, s: u8, m: u8, imm32: u32, usage: &mut [i16; 8]) -> Op {
    let (dst, src) = (d % 8, s % 8);
    let mem_mask = if !m.is_multiple_of(4) { L1 } else { L2 };
    let mut op = Op {
        kind: K::Nop,
        dst,
        src,
        shift: 0,
        target: 0,
        mask: 0,
        imm: sext(imm32),
    };
    // Register and memory forms, chosen by whether source and destination differ.
    let r_or_i = |op: &mut Op, r: K, i: K| op.kind = if src != dst { r } else { i };
    let memory = |op: &mut Op, kind: K| {
        op.kind = kind;
        if src != dst {
            op.mask = mem_mask;
        } else {
            op.src = ZERO as u8;
            op.mask = L3;
        }
    };
    match TYPES[usize::from(opcode)] {
        0 => {
            op.kind = K::IaddRs;
            op.shift = (m >> 2) % 4;
            op.imm = if dst == 5 { sext(imm32) } else { 0 };
        }
        1 => memory(&mut op, K::IaddM),
        2 => r_or_i(&mut op, K::IsubR, K::IsubI),
        3 => memory(&mut op, K::IsubM),
        4 => r_or_i(&mut op, K::ImulR, K::ImulI),
        5 => memory(&mut op, K::ImulM),
        6 => op.kind = K::ImulhR,
        7 => memory(&mut op, K::ImulhM),
        8 => op.kind = K::IsmulhR,
        9 => memory(&mut op, K::IsmulhM),
        10 => {
            if imm32 & imm32.wrapping_sub(1) == 0 {
                return op;
            }
            op.kind = K::ImulI;
            op.imm = crate::reciprocal(imm32);
        }
        11 => op.kind = K::InegR,
        12 => r_or_i(&mut op, K::IxorR, K::IxorI),
        13 => memory(&mut op, K::IxorM),
        14 | 15 => {
            let (r, i) = if TYPES[usize::from(opcode)] == 14 {
                (K::IrorR, K::IrorI)
            } else {
                (K::IrolR, K::IrolI)
            };
            r_or_i(&mut op, r, i);
            op.imm = u64::from(imm32);
        }
        16 => {
            if src == dst {
                return op;
            }
            op.kind = K::IswapR;
            usage[usize::from(src)] = i;
        }
        17 => {
            op.kind = K::FswapR;
            return op;
        }
        18 | 20 => {
            op.kind = if TYPES[usize::from(opcode)] == 18 {
                K::FaddR
            } else {
                K::FsubR
            };
            op.dst = d % 4;
            op.src = s % 4;
            return op;
        }
        19 | 21 | 24 => {
            op.kind = match TYPES[usize::from(opcode)] {
                19 => K::FaddM,
                21 => K::FsubM,
                _ => K::FdivM,
            };
            op.dst = d % 4;
            op.mask = mem_mask;
            return op;
        }
        22 => {
            op.kind = K::FscalR;
            op.dst = d % 4;
            return op;
        }
        23 => {
            op.kind = K::FmulR;
            op.dst = d % 4;
            op.src = s % 4;
            return op;
        }
        25 => {
            op.kind = K::FsqrtR;
            op.dst = d % 4;
            return op;
        }
        26 => {
            let shift = (m >> 4) + 8;
            op.kind = K::Cbranch;
            op.target = usage[usize::from(dst)];
            op.imm = (sext(imm32) | (1 << shift)) & !(1 << (shift - 1));
            op.mask = 255 << shift;
            *usage = [i; 8];
            return op;
        }
        27 => {
            op.kind = K::Cfround;
            op.imm = u64::from(imm32 & 63);
            return op;
        }
        28 => {
            op.kind = K::Istore;
            op.mask = if (m >> 4) < 14 { mem_mask } else { L3 };
            return op;
        }
        _ => return op,
    }
    usage[usize::from(dst)] = i;
    op
}

/// Register file and constants, laid out for generated code.
#[repr(C, align(16))]
pub struct State {
    pub r: [u64; 8],
    pub f: [[f64; 2]; 4],
    pub e: [[f64; 2]; 4],
    pub a: [[f64; 2]; 4],
    mantissa: [u64; 2],
    emask: [u64; 2],
    scale: [u64; 2],
    tmp: [u32; 4],
    addr: [u32; 4],
}

/// A RandomX virtual machine. Reuse it: each one holds a 2 MiB scratchpad.
pub struct Vm {
    memory: Memory,
    scratchpad: crate::pages::Pages,
    s: State,
    mode: u32,
    #[cfg(target_arch = "x86_64")]
    jit: Option<crate::jit::Code>,
}
impl Vm {
    /// Uses generated machine code where supported, otherwise the interpreter.
    pub fn new(memory: Memory) -> Self {
        #[allow(unused_mut)]
        let mut vm = Self::interpreted(memory);
        #[cfg(target_arch = "x86_64")]
        {
            vm.jit = crate::jit::Code::new(64 * 1024);
            // A shared cache's code may come from another thread.
            crate::jit::serialize();
        }
        vm
    }
    /// Always interprets: slower, and the reference for the generated code.
    pub fn interpreted(memory: Memory) -> Self {
        Self {
            memory,
            scratchpad: crate::pages::Pages::new(SCRATCHPAD / 8),
            s: State {
                r: [0; 8],
                f: [[0.0; 2]; 4],
                e: [[0.0; 2]; 4],
                a: [[0.0; 2]; 4],
                mantissa: [DYNAMIC_MANTISSA; 2],
                emask: [0; 2],
                scale: [SCALE; 2],
                tmp: [0; 4],
                addr: [0; 4],
            },
            mode: 0,
            #[cfg(target_arch = "x86_64")]
            jit: None,
        }
    }
    /// The 256-bit RandomX hash of `input`.
    pub fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        let keys = self.memory.variant().keys();
        let mut seed: [u8; 64] = blake2b(input);
        aes::fill1(keys, &mut seed, &mut self.scratchpad);
        self.mode = 0;
        for chain in 0..PROGRAMS {
            self.run(&Program::generate(keys, &seed));
            if chain + 1 < PROGRAMS {
                seed = blake2b(&self.register_file());
            }
        }
        let a = aes::hash1(keys, &self.scratchpad);
        for (i, reg) in self.s.a.iter_mut().enumerate() {
            let lane = |j: usize| {
                let at = 16 * i + 8 * j;
                f64::from_bits(u64::from_le_bytes(a[at..at + 8].try_into().expect("8")))
            };
            *reg = [lane(0), lane(1)];
        }
        blake2b(&self.register_file())
    }
    fn register_file(&self) -> [u8; 256] {
        let mut out = [0u8; 256];
        let s = &self.s;
        let words =
            s.r.iter()
                .copied()
                .chain([s.f, s.e, s.a].into_iter().flatten().flat_map(bits));
        for (chunk, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            chunk.copy_from_slice(&w.to_le_bytes());
        }
        out
    }
    fn run(&mut self, p: &Program) {
        let small = |e: u64| {
            let exponent = ((e >> 59) + 1023) & 2047;
            f64::from_bits((exponent << 52) | (e & MANTISSA))
        };
        for i in 0..4 {
            self.s.a[i] = [small(p.entropy[2 * i]), small(p.entropy[2 * i + 1])];
        }
        let mut ma = p.entropy[8] as u32 & LINE_ALIGN;
        let mut mx = p.entropy[10] as u32;
        let rr = p.entropy[12];
        let read = [
            (rr & 1) as usize,
            2 + (rr >> 1 & 1) as usize,
            4 + (rr >> 2 & 1) as usize,
            6 + (rr >> 3 & 1) as usize,
        ];
        let offset = (p.entropy[13] % (EXTRA_ITEMS + 1)) * 64;
        let float_mask = |e: u64| (e & ((1 << 22) - 1)) | ((0x300 | ((e >> 60) << 4)) << 52);
        self.s.emask = [float_mask(p.entropy[14]), float_mask(p.entropy[15])];
        let emask = self.s.emask;
        let masked = move |x: [f64; 2]| {
            let b = bits(x);
            from_bits([
                (b[0] & DYNAMIC_MANTISSA) | emask[0],
                (b[1] & DYNAMIC_MANTISSA) | emask[1],
            ])
        };
        #[cfg(target_arch = "x86_64")]
        let jit = self.jit.as_mut().and_then(|code| {
            let mut asm = crate::jit::Asm::default();
            let ops: Vec<crate::jit::Op> = p
                .ops
                .iter()
                .map(|o| (o.kind as u8, o.dst, o.src, o.shift, o.target, o.mask, o.imm))
                .collect();
            let full = matches!(self.memory, Memory::Full(_)).then_some(read.map(|r| r as u8));
            crate::jit::program(&mut asm, &ops, &LAYOUT, full);
            code.write(&asm.0).then_some(&*code)
        });

        self.s.r = [0; 8];
        let (s, sp) = (&mut self.s, &mut self.scratchpad);
        let fpu = fpu::Mode::enter(self.mode);
        let mut mode = self.mode;
        let (mut sp0, mut sp1) = (mx, ma);
        #[cfg(target_arch = "x86_64")]
        if let (Some(code), Memory::Full(d)) = (&jit, &self.memory) {
            s.addr = [mx, ma, mx, ma];
            code.full(s, sp, d.base().wrapping_add(offset as usize));
            self.mode = fpu::current();
            drop(fpu);
            return;
        }
        for _ in 0..ITERATIONS {
            let mix = s.r[read[0]] ^ s.r[read[1]];
            sp0 = (sp0 ^ mix as u32) & L3_LINE;
            sp1 = (sp1 ^ (mix >> 32) as u32) & L3_LINE;
            let (w0, w1) = ((sp0 / 8) as usize, (sp1 / 8) as usize);
            for i in 0..8 {
                s.r[i] ^= sp[w0 + i];
            }
            for i in 0..4 {
                s.f[i] = cvt(sp[w1 + i]);
                s.e[i] = masked(cvt(sp[w1 + 4 + i]));
            }
            #[cfg(target_arch = "x86_64")]
            if let Some(code) = &jit {
                code.program(s, sp);
            } else {
                interpret(&p.ops, s, sp, &masked, &fpu, &mut mode);
            }
            #[cfg(not(target_arch = "x86_64"))]
            interpret(&p.ops, s, sp, &masked, &fpu, &mut mode);
            mx ^= (s.r[read[2]] ^ s.r[read[3]]) as u32;
            mx &= LINE_ALIGN;
            self.memory.prefetch((offset + u64::from(mx)) / 64);
            self.memory.read((offset + u64::from(ma)) / 64, &mut s.r);
            std::mem::swap(&mut mx, &mut ma);
            sp[w1..w1 + 8].copy_from_slice(&s.r);
            for i in 0..4 {
                let (x, y) = (bits(s.f[i]), bits(s.e[i]));
                s.f[i] = from_bits([x[0] ^ y[0], x[1] ^ y[1]]);
                sp[w0 + 2 * i] = x[0] ^ y[0];
                sp[w0 + 2 * i + 1] = x[1] ^ y[1];
            }
            sp0 = 0;
            sp1 = 0;
        }
        #[cfg(target_arch = "x86_64")]
        if jit.is_some() {
            mode = fpu::current();
        }
        drop(fpu);
        self.mode = mode;
    }
}

#[cfg(target_arch = "x86_64")]
const LAYOUT: crate::jit::Layout = crate::jit::Layout {
    f: std::mem::offset_of!(State, f) as u32,
    e: std::mem::offset_of!(State, e) as u32,
    a: std::mem::offset_of!(State, a) as u32,
    mantissa: std::mem::offset_of!(State, mantissa) as u32,
    emask: std::mem::offset_of!(State, emask) as u32,
    scale: std::mem::offset_of!(State, scale) as u32,
    tmp: std::mem::offset_of!(State, tmp) as u32,
    addr: std::mem::offset_of!(State, addr) as u32,
};

/// One iteration of a program, interpreted.
fn interpret(
    ops: &[Op; PROGRAM_SIZE],
    st: &mut State,
    sp: &mut [u64],
    masked: &impl Fn([f64; 2]) -> [f64; 2],
    fpu: &fpu::Mode,
    mode: &mut u32,
) {
    let mut r = [0u64; 9];
    r[..8].copy_from_slice(&st.r);
    let (f, e, a) = (&mut st.f, &mut st.e, &st.a);
    let mut pc = 0usize;
    while pc < PROGRAM_SIZE {
        let o = &ops[pc];
        let (d, s) = (usize::from(o.dst), usize::from(o.src));
        let load =
            |sp: &[u64], mask: u32| sp[((r[s].wrapping_add(o.imm) as u32 & mask) / 8) as usize];
        match o.kind {
            K::IaddRs => r[d] = r[d].wrapping_add((r[s] << o.shift).wrapping_add(o.imm)),
            K::IaddM => r[d] = r[d].wrapping_add(load(sp, o.mask)),
            K::IsubR => r[d] = r[d].wrapping_sub(r[s]),
            K::IsubI => r[d] = r[d].wrapping_sub(o.imm),
            K::IsubM => r[d] = r[d].wrapping_sub(load(sp, o.mask)),
            K::ImulR => r[d] = r[d].wrapping_mul(r[s]),
            K::ImulI => r[d] = r[d].wrapping_mul(o.imm),
            K::ImulM => r[d] = r[d].wrapping_mul(load(sp, o.mask)),
            K::ImulhR => r[d] = mulh(r[d], r[s]),
            K::ImulhM => r[d] = mulh(r[d], load(sp, o.mask)),
            K::IsmulhR => r[d] = smulh(r[d], r[s]),
            K::IsmulhM => r[d] = smulh(r[d], load(sp, o.mask)),
            K::InegR => r[d] = r[d].wrapping_neg(),
            K::IxorR => r[d] ^= r[s],
            K::IxorI => r[d] ^= o.imm,
            K::IxorM => r[d] ^= load(sp, o.mask),
            K::IrorR => r[d] = r[d].rotate_right((r[s] & 63) as u32),
            K::IrorI => r[d] = r[d].rotate_right((o.imm & 63) as u32),
            K::IrolR => r[d] = r[d].rotate_left((r[s] & 63) as u32),
            K::IrolI => r[d] = r[d].rotate_left((o.imm & 63) as u32),
            K::IswapR => r.swap(d, s),
            K::FswapR => {
                let x = if d < 4 { &mut f[d] } else { &mut e[d - 4] };
                x.swap(0, 1);
            }
            K::FaddR => f[d] = [fpu::add(f[d][0], a[s][0]), fpu::add(f[d][1], a[s][1])],
            K::FaddM => {
                let x = cvt(load(sp, o.mask));
                f[d] = [fpu::add(f[d][0], x[0]), fpu::add(f[d][1], x[1])];
            }
            K::FsubR => f[d] = [fpu::sub(f[d][0], a[s][0]), fpu::sub(f[d][1], a[s][1])],
            K::FsubM => {
                let x = cvt(load(sp, o.mask));
                f[d] = [fpu::sub(f[d][0], x[0]), fpu::sub(f[d][1], x[1])];
            }
            K::FscalR => {
                let b = bits(f[d]);
                f[d] = from_bits([b[0] ^ SCALE, b[1] ^ SCALE]);
            }
            K::FmulR => e[d] = [fpu::mul(e[d][0], a[s][0]), fpu::mul(e[d][1], a[s][1])],
            K::FdivM => {
                let x = masked(cvt(load(sp, o.mask)));
                e[d] = [fpu::div(e[d][0], x[0]), fpu::div(e[d][1], x[1])];
            }
            K::FsqrtR => e[d] = [fpu::sqrt(e[d][0]), fpu::sqrt(e[d][1])],
            K::Cbranch => {
                r[d] = r[d].wrapping_add(o.imm);
                if r[d] & u64::from(o.mask) == 0 {
                    pc = (o.target + 1) as usize;
                    continue;
                }
            }
            K::Cfround => {
                *mode = (r[s].rotate_right(o.imm as u32) % 4) as u32;
                fpu.set(*mode);
            }
            K::Istore => {
                let at = (r[d].wrapping_add(o.imm) as u32 & o.mask) / 8;
                sp[at as usize] = r[s];
            }
            K::Nop => {}
        }
        pc += 1;
    }
    st.r.copy_from_slice(&r[..8]);
}

fn mulh(a: u64, b: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) >> 64) as u64
}
fn smulh(a: u64, b: u64) -> u64 {
    ((i128::from(a as i64) * i128::from(b as i64)) >> 64) as u64
}
