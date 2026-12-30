// Autolykos v2 on graphics cards. 64-bit words are vec2<u32> (low, high).
// The table is split across four 512 MiB buffers of 2^24 elements; each element is
// eight big-endian u32 limbs with the top byte clear.

struct Params {
    msg: array<vec4<u32>, 2>,     // message as little-endian u32 words
    target_: array<vec4<u32>, 2>, // big-endian limbs
    first: u32,                   // build: first element; mine: low nonce word of item 0
    count: u32,
    height: u32,
    prefix: u32,                  // high nonce word
    debug: u32,
}

@group(0) @binding(0) var<uniform> p: Params;
@group(0) @binding(1) var<storage, read_write> t0: array<vec4<u32>>;
@group(0) @binding(2) var<storage, read_write> t1: array<vec4<u32>>;
@group(0) @binding(3) var<storage, read_write> t2: array<vec4<u32>>;
@group(0) @binding(4) var<storage, read_write> t3: array<vec4<u32>>;
@group(0) @binding(5) var<storage, read_write> found: array<atomic<u32>, 65>; // count, then nonces
@group(0) @binding(6) var<storage, read_write> dbg: array<u32>;

const MASK: u32 = 0x3ffffffu;
// Frith's M_XOR (frith-autolykos), high and low 32 bits.
const M_HI: u32 = 0x54d7371fu;
const M_LO: u32 = 0x34690c1du;

const IV = array<vec2<u32>, 8>(
    vec2(0xf3bcc908u, 0x6a09e667u), vec2(0x84caa73bu, 0xbb67ae85u),
    vec2(0xfe94f82bu, 0x3c6ef372u), vec2(0x5f1d36f1u, 0xa54ff53au),
    vec2(0xade682d1u, 0x510e527fu), vec2(0x2b3e6c1fu, 0x9b05688cu),
    vec2(0xfb41bd6bu, 0x1f83d9abu), vec2(0x137e2179u, 0x5be0cd19u),
);
const SIGMA = array<array<u32, 16>, 12>(
    array(0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u),
    array(14u, 10u, 4u, 8u, 9u, 15u, 13u, 6u, 1u, 12u, 0u, 2u, 11u, 7u, 5u, 3u),
    array(11u, 8u, 12u, 0u, 5u, 2u, 15u, 13u, 10u, 14u, 3u, 6u, 7u, 1u, 9u, 4u),
    array(7u, 9u, 3u, 1u, 13u, 12u, 11u, 14u, 2u, 6u, 5u, 10u, 4u, 0u, 15u, 8u),
    array(9u, 0u, 5u, 7u, 2u, 4u, 10u, 15u, 14u, 1u, 11u, 12u, 6u, 8u, 3u, 13u),
    array(2u, 12u, 6u, 10u, 0u, 11u, 8u, 3u, 4u, 13u, 7u, 5u, 15u, 14u, 1u, 9u),
    array(12u, 5u, 1u, 15u, 14u, 13u, 4u, 10u, 0u, 7u, 6u, 3u, 9u, 2u, 8u, 11u),
    array(13u, 11u, 7u, 14u, 12u, 1u, 3u, 9u, 5u, 0u, 15u, 4u, 8u, 6u, 2u, 10u),
    array(6u, 15u, 14u, 9u, 11u, 3u, 0u, 8u, 12u, 2u, 13u, 7u, 1u, 4u, 10u, 5u),
    array(10u, 2u, 8u, 4u, 7u, 6u, 1u, 5u, 15u, 11u, 9u, 14u, 3u, 12u, 13u, 0u),
    array(0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u),
    array(14u, 10u, 4u, 8u, 9u, 15u, 13u, 6u, 1u, 12u, 0u, 2u, 11u, 7u, 5u, 3u),
);

fn add(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
    let lo = a.x + b.x;
    return vec2(lo, a.y + b.y + select(0u, 1u, lo < a.x));
}
fn rotr24(a: vec2<u32>) -> vec2<u32> {
    return vec2((a.x >> 24u) | (a.y << 8u), (a.y >> 24u) | (a.x << 8u));
}
fn rotr16(a: vec2<u32>) -> vec2<u32> {
    return vec2((a.x >> 16u) | (a.y << 16u), (a.y >> 16u) | (a.x << 16u));
}
fn rotr63(a: vec2<u32>) -> vec2<u32> {
    return vec2((a.x << 1u) | (a.y >> 31u), (a.y << 1u) | (a.x >> 31u));
}
fn bswap(x: u32) -> u32 {
    return (x >> 24u) | ((x >> 8u) & 0xff00u) | ((x << 8u) & 0xff0000u) | (x << 24u);
}

var<private> h: array<vec2<u32>, 8>;
var<private> m: array<vec2<u32>, 16>;
var<private> v: array<vec2<u32>, 16>;

fn g(a: u32, b: u32, c: u32, d: u32, x: vec2<u32>, y: vec2<u32>) {
    v[a] = add(add(v[a], v[b]), x);
    v[d] = (v[d] ^ v[a]).yx;
    v[c] = add(v[c], v[d]);
    v[b] = rotr24(v[b] ^ v[c]);
    v[a] = add(add(v[a], v[b]), y);
    v[d] = rotr16(v[d] ^ v[a]);
    v[c] = add(v[c], v[d]);
    v[b] = rotr63(v[b] ^ v[c]);
}
fn start() {
    h = IV;
    h[0].x ^= 0x01010020u; // 32-byte digest, no key
}
fn compress(counter: u32, last: bool) {
    for (var i = 0u; i < 8u; i++) {
        v[i] = h[i];
        v[i + 8u] = IV[i];
    }
    v[12].x ^= counter;
    if last {
        v[14] = ~v[14];
    }
    for (var r = 0u; r < 12u; r++) {
        let s = SIGMA[r];
        g(0u, 4u, 8u, 12u, m[s[0]], m[s[1]]);
        g(1u, 5u, 9u, 13u, m[s[2]], m[s[3]]);
        g(2u, 6u, 10u, 14u, m[s[4]], m[s[5]]);
        g(3u, 7u, 11u, 15u, m[s[6]], m[s[7]]);
        g(0u, 5u, 10u, 15u, m[s[8]], m[s[9]]);
        g(1u, 6u, 11u, 12u, m[s[10]], m[s[11]]);
        g(2u, 7u, 8u, 13u, m[s[12]], m[s[13]]);
        g(3u, 4u, 9u, 14u, m[s[14]], m[s[15]]);
    }
    for (var i = 0u; i < 8u; i++) {
        h[i] ^= v[i] ^ v[i + 8u];
    }
}
// Digest as big-endian limbs.
fn limb(k: u32) -> u32 {
    let w = h[k / 2u];
    return bswap(select(w.y, w.x, k % 2u == 0u));
}
fn index(gid: vec3<u32>, groups: vec3<u32>) -> u32 {
    return gid.x + gid.y * groups.x * 64u;
}

fn load(i: u32, half: u32) -> vec4<u32> {
    let j = (i & 0xffffffu) * 2u + half;
    switch i >> 24u {
        case 0u: { return t0[j]; }
        case 1u: { return t1[j]; }
        case 2u: { return t2[j]; }
        default: { return t3[j]; }
    }
}
fn store(i: u32, half: u32, x: vec4<u32>) {
    let j = (i & 0xffffffu) * 2u + half;
    switch i >> 24u {
        case 0u: { t0[j] = x; }
        case 1u: { t1[j] = x; }
        case 2u: { t2[j] = x; }
        default: { t3[j] = x; }
    }
}

// Element i: BLAKE2b-256(i ‖ height ‖ M), M being 0..1024, each XORed with M_XOR, as
// 8-byte big-endian numbers.
@compute @workgroup_size(64)
fn build(@builtin(global_invocation_id) gid: vec3<u32>, @builtin(num_workgroups) groups: vec3<u32>) {
    let local = index(gid, groups);
    if local >= p.count {
        return;
    }
    let i = p.first + local;
    start();
    for (var b = 0u; b < 64u; b++) {
        for (var j = 0u; j < 16u; j++) {
            m[j] = vec2(bswap(M_HI), bswap((b * 16u + j - 1u) ^ M_LO));
        }
        if b == 0u {
            m[0] = vec2(bswap(i), bswap(p.height));
        }
        compress((b + 1u) * 128u, false);
    }
    m[0] = vec2(bswap(M_HI), bswap(1023u ^ M_LO));
    for (var j = 1u; j < 16u; j++) {
        m[j] = vec2(0u);
    }
    compress(8200u, true);
    store(i, 0u, vec4(limb(0u) & 0xffffffu, limb(1u), limb(2u), limb(3u)));
    store(i, 1u, vec4(limb(4u), limb(5u), limb(6u), limb(7u)));
}

var<private> bytes: array<u32, 18>;
fn put(k: u32, b: u32) {
    bytes[k / 4u] |= (b & 0xffu) << (8u * (k % 4u));
}
fn msg_byte(k: u32) -> u32 {
    return (p.msg[k / 16u][(k / 4u) % 4u] >> (8u * (k % 4u))) & 0xffu;
}

@compute @workgroup_size(64)
fn mine(@builtin(global_invocation_id) gid: vec3<u32>, @builtin(num_workgroups) groups: vec3<u32>) {
    let local = index(gid, groups);
    if local >= p.count {
        return;
    }
    let lo = p.first + local;
    // Starting element: BLAKE2b-256(msg ‖ nonce), last 8 bytes mod N.
    start();
    for (var j = 0u; j < 16u; j++) {
        m[j] = vec2(0u);
    }
    for (var j = 0u; j < 4u; j++) {
        m[j] = vec2(p.msg[j / 2u][(j % 2u) * 2u], p.msg[j / 2u][(j % 2u) * 2u + 1u]);
    }
    m[4] = vec2(bswap(p.prefix), bswap(lo));
    compress(40u, true);
    let first = bswap(h[3].y) & MASK;
    // Index seed: BLAKE2b-256(element[1..32] ‖ msg ‖ nonce).
    let e0 = load(first, 0u);
    let e1 = load(first, 1u);
    let e = array<u32, 8>(e0.x, e0.y, e0.z, e0.w, e1.x, e1.y, e1.z, e1.w);
    for (var j = 0u; j < 18u; j++) {
        bytes[j] = 0u;
    }
    for (var k = 1u; k < 32u; k++) {
        put(k - 1u, e[k / 4u] >> (24u - 8u * (k % 4u)));
    }
    for (var k = 0u; k < 32u; k++) {
        put(31u + k, msg_byte(k));
    }
    for (var k = 0u; k < 4u; k++) {
        put(63u + k, p.prefix >> (24u - 8u * k));
        put(67u + k, lo >> (24u - 8u * k));
    }
    start();
    for (var j = 0u; j < 16u; j++) {
        m[j] = vec2(0u);
    }
    for (var j = 0u; j < 9u; j++) {
        m[j] = vec2(bytes[2u * j], bytes[2u * j + 1u]);
    }
    compress(71u, true);
    // Seed bytes, extended by its first three.
    var seed: array<u32, 11>;
    for (var j = 0u; j < 8u; j++) {
        seed[j] = select(h[j / 2u].y, h[j / 2u].x, j % 2u == 0u);
    }
    seed[8] = seed[0];
    var sum: array<u32, 8>;
    for (var k = 0u; k < 32u; k++) {
        var idx = 0u;
        for (var q = 0u; q < 4u; q++) {
            let at = k + q;
            idx = (idx << 8u) | ((seed[at / 4u] >> (8u * (at % 4u))) & 0xffu);
        }
        idx &= MASK;
        let a = load(idx, 0u);
        let b = load(idx, 1u);
        let x = array<u32, 8>(a.x, a.y, a.z, a.w, b.x, b.y, b.z, b.w);
        var carry = 0u;
        for (var l = 8u; l > 0u; l--) {
            let s = sum[l - 1u] + x[l - 1u];
            let c1 = select(0u, 1u, s < x[l - 1u]);
            let s2 = s + carry;
            let c2 = select(0u, 1u, s2 < s);
            sum[l - 1u] = s2;
            carry = c1 + c2;
        }
    }
    // Hit: BLAKE2b-256 of the sum as 32 big-endian bytes.
    start();
    for (var j = 0u; j < 16u; j++) {
        m[j] = vec2(0u);
    }
    for (var j = 0u; j < 4u; j++) {
        m[j] = vec2(bswap(sum[2u * j]), bswap(sum[2u * j + 1u]));
    }
    compress(32u, true);
    if p.debug != 0u {
        for (var l = 0u; l < 8u; l++) {
            dbg[local * 8u + l] = limb(l);
        }
        return;
    }
    for (var l = 0u; l < 8u; l++) {
        let have = limb(l);
        let want = p.target_[l / 4u][l % 4u];
        if have < want {
            break;
        }
        if have > want {
            return;
        }
    }
    let k = atomicAdd(&found[0], 1u);
    // MAX_HITS in lib.rs.
    if k < 1024u {
        atomicStore(&found[1u + k], lo);
    }
}
