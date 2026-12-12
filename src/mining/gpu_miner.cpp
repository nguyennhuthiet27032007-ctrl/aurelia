#include "mining/gpu_miner.h"

#if defined(_WIN32) || defined(__linux__)

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "crypto/hash.h"

namespace aurelia {
namespace {

// ---------------------------------------------------------------------------
// Host Keccak-f1600 (prefix-state computation only). Correctness is
// self-checked against OpenSSL SHA3-512 at init; found nonces are always
// re-verified with the canonical BlockHeader::hash() by callers, so this
// code can never emit an invalid block — at worst it would miss solutions.
// ---------------------------------------------------------------------------

inline uint64_t rotl64(uint64_t x, unsigned n) {
    const unsigned s = n & 63;
    return (x << s) | (x >> ((64 - s) & 63));
}

const uint64_t kKeccakRc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

// r[x][y] rotation offsets.
const uint32_t kKeccakRot[5][5] = {
    {0, 36, 3, 41, 18},
    {1, 44, 10, 45, 2},
    {62, 6, 43, 15, 61},
    {28, 55, 25, 21, 56},
    {27, 20, 39, 8, 14},
};

void keccak_f1600(uint64_t s[25]) {
    for (int round = 0; round < 24; ++round) {
        uint64_t c[5];
        uint64_t d[5];
        uint64_t b[25];
        for (int x = 0; x < 5; ++x) c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        for (int x = 0; x < 5; ++x) d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
        for (int x = 0; x < 5; ++x) {
            for (int y = 0; y < 5; ++y) s[x + 5 * y] ^= d[x];
        }
        for (int x = 0; x < 5; ++x) {
            for (int y = 0; y < 5; ++y) {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(s[x + 5 * y], kKeccakRot[x][y]);
            }
        }
        for (int x = 0; x < 5; ++x) {
            for (int y = 0; y < 5; ++y) {
                s[x + 5 * y] = b[x + 5 * y] ^ (~b[((x + 1) % 5) + 5 * y] & b[((x + 2) % 5) + 5 * y]);
            }
        }
        s[0] ^= kKeccakRc[round];
    }
}

inline uint64_t load_le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

void absorb_block(uint64_t s[25], const uint8_t* block72) {
    for (int i = 0; i < 9; ++i) s[i] ^= load_le64(block72 + 8 * i);
    keccak_f1600(s);
}

void sha3_512_host(const uint8_t* data, size_t len, uint8_t out[64]) {
    uint64_t s[25] = {};
    while (len >= 72) {
        absorb_block(s, data);
        data += 72;
        len -= 72;
    }
    uint8_t blk[72] = {};
    std::memcpy(blk, data, len);
    blk[len] = 0x06; // SHA3 domain/padding bits
    blk[71] ^= 0x80;
    for (int i = 0; i < 9; ++i) s[i] ^= load_le64(blk + 8 * i);
    keccak_f1600(s);
    for (int i = 0; i < 64; ++i) {
        out[i] = static_cast<uint8_t>(s[i / 8] >> (8 * (i % 8)));
    }
}

bool host_keccak_selfcheck() {
    auto check = [](const uint8_t* data, size_t len) {
        uint8_t mine[64];
        sha3_512_host(data, len, mine);
        Hash512 ref = sha3_512(Bytes(data, data + len));
        return std::memcmp(mine, ref.data(), 64) == 0;
    };
    if (!check(reinterpret_cast<const uint8_t*>(""), 0)) return false;
    if (!check(reinterpret_cast<const uint8_t*>("abc"), 3)) return false;
    uint8_t buf[1024];
    for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = static_cast<uint8_t>(i * 31 + 7);
    for (size_t len : {size_t{71}, size_t{72}, size_t{73}, size_t{216}, size_t{228}, size_t{1000}}) {
        if (!check(buf, len)) return false;
    }
    return true;
}

// Keccak state after absorbing domain || header[0..204) (216 bytes =
// exactly 3 rate blocks). Per attempt the kernel absorbs one final
// block: nonce(8 LE) || tx_count(4 LE) || pad.
void prefix_state(const BlockHeader& tmpl, uint64_t s[25]) {
    std::memset(s, 0, 25 * sizeof(uint64_t));
    const Bytes ser = tmpl.serialize();
    uint8_t buf[216];
    std::memcpy(buf, "AUR-BLOCK-v1", 12);
    const size_t take = ser.size() < 204 ? ser.size() : 204;
    std::memcpy(buf + 12, ser.data(), take);
    std::memset(buf + 12 + take, 0, sizeof(buf) - 12 - take);
    absorb_block(s, buf);
    absorb_block(s, buf + 72);
    absorb_block(s, buf + 144);
}

// ---------------------------------------------------------------------------
// Minimal OpenCL declarations (runtime-loaded; no SDK headers needed).
// ---------------------------------------------------------------------------

typedef int32_t cl_int;
typedef uint32_t cl_uint;
typedef uint64_t cl_ulong;
typedef uint32_t cl_bool;
typedef void* cl_platform_id;
typedef void* cl_device_id;
typedef void* cl_context;
typedef void* cl_command_queue;
typedef void* cl_program;
typedef void* cl_kernel;
typedef void* cl_mem;

constexpr cl_int CL_SUCCESS = 0;
constexpr cl_ulong CL_DEVICE_TYPE_GPU = 1ull << 2;
constexpr cl_uint CL_DEVICE_TYPE_PARAM = 0x1000;
constexpr cl_uint CL_DEVICE_MAX_COMPUTE_UNITS = 0x1002;
constexpr cl_uint CL_DEVICE_NAME_PARAM = 0x102B;
constexpr cl_uint CL_PLATFORM_NAME_PARAM = 0x0902;
constexpr cl_uint CL_PROGRAM_BUILD_LOG = 0x1183;
constexpr cl_ulong CL_MEM_READ_WRITE = 1ull << 0;
constexpr cl_ulong CL_MEM_READ_ONLY = 1ull << 2;
constexpr cl_ulong CL_MEM_COPY_HOST_PTR = 1ull << 5;
constexpr cl_bool CL_TRUE_BOOL = 1;

typedef cl_int (*FnGetPlatformIDs)(cl_uint, cl_platform_id*, cl_uint*);
typedef cl_int (*FnGetDeviceIDs)(cl_platform_id, cl_ulong, cl_uint, cl_device_id*, cl_uint*);
typedef cl_int (*FnGetDeviceInfo)(cl_device_id, cl_uint, size_t, void*, size_t*);
typedef cl_int (*FnGetPlatformInfo)(cl_platform_id, cl_uint, size_t, void*, size_t*);
typedef cl_context (*FnCreateContext)(const void*, cl_uint, const cl_device_id*, void*, void*, cl_int*);
typedef cl_command_queue (*FnCreateQueueProps)(cl_context, cl_device_id, const cl_ulong*, cl_int*);
typedef cl_command_queue (*FnCreateQueue)(cl_context, cl_device_id, cl_ulong, cl_int*);
typedef cl_program (*FnCreateProgram)(cl_context, cl_uint, const char**, const size_t*, cl_int*);
typedef cl_int (*FnBuildProgram)(cl_program, cl_uint, const cl_device_id*, const char*, void*, void*);
typedef cl_int (*FnGetProgramBuildInfo)(cl_program, cl_device_id, cl_uint, size_t, void*, size_t*);
typedef cl_kernel (*FnCreateKernel)(cl_program, const char*, cl_int*);
typedef cl_mem (*FnCreateBuffer)(cl_context, cl_ulong, size_t, void*, cl_int*);
typedef cl_int (*FnSetKernelArg)(cl_kernel, cl_uint, size_t, const void*);
typedef cl_int (*FnEnqueueNDRange)(cl_command_queue, cl_kernel, cl_uint, const size_t*, const size_t*,
                                   const size_t*, cl_uint, const void*, void*);
typedef cl_int (*FnEnqueueReadBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, void*, cl_uint,
                                      const void*, void*);
typedef cl_int (*FnEnqueueWriteBuffer)(cl_command_queue, cl_mem, cl_bool, size_t, size_t, const void*,
                                       cl_uint, const void*, void*);
typedef cl_int (*FnReleaseMemObject)(cl_mem);

// F75 register-resident kernel: 25 named scalar lanes (a[x][y] written
// aXY), rounds unrolled by macro. The F71 array-state kernel below is
// kept as an automatic fallback if this one fails to build/self-check
// on a given driver. Lane index in the state buffer is x + 5*y.
// F75 32-bit split-lane kernel: each 64-bit lane is carried as an
// explicit (lo,hi) uint pair. Consumer GPUs execute INT32 logic at up
// to 2x the INT64 rate, and paired halves double available ILP; whether
// that wins on a given driver is measured (candidate order in build_ctx
// is set from measured rates, self-check gates correctness either way).
const char* kKernelSource32 = R"CLC(
#define ROTL64P(dl, dh, sl, sh, n) do { \
    if ((n) < 32) { \
        uint b_ = (uint)(n); \
        (dl) = ((sl) << b_) | ((sh) >> (32 - b_)); \
        (dh) = ((sh) << b_) | ((sl) >> (32 - b_)); \
    } else { \
        uint b_ = (uint)((n) - 32); \
        (dl) = ((sh) << b_) | ((sl) >> (32 - b_)); \
        (dh) = ((sl) << b_) | ((sh) >> (32 - b_)); \
    } \
} while (0)
#define KECCAK_ROUND32(rc) do { \
    uint c0l = a00l^a01l^a02l^a03l^a04l; uint c0h = a00h^a01h^a02h^a03h^a04h; \
    uint c1l = a10l^a11l^a12l^a13l^a14l; uint c1h = a10h^a11h^a12h^a13h^a14h; \
    uint c2l = a20l^a21l^a22l^a23l^a24l; uint c2h = a20h^a21h^a22h^a23h^a24h; \
    uint c3l = a30l^a31l^a32l^a33l^a34l; uint c3h = a30h^a31h^a32h^a33h^a34h; \
    uint c4l = a40l^a41l^a42l^a43l^a44l; uint c4h = a40h^a41h^a42h^a43h^a44h; \
    uint d0l, d0h, d1l, d1h, d2l, d2h, d3l, d3h, d4l, d4h; \
    ROTL64P(d0l, d0h, c1l, c1h, 1); d0l ^= c4l; d0h ^= c4h; \
    ROTL64P(d1l, d1h, c2l, c2h, 1); d1l ^= c0l; d1h ^= c0h; \
    ROTL64P(d2l, d2h, c3l, c3h, 1); d2l ^= c1l; d2h ^= c1h; \
    ROTL64P(d3l, d3h, c4l, c4h, 1); d3l ^= c2l; d3h ^= c2h; \
    ROTL64P(d4l, d4h, c0l, c0h, 1); d4l ^= c3l; d4h ^= c3h; \
    a00l ^= d0l; a00h ^= d0h; a01l ^= d0l; a01h ^= d0h; a02l ^= d0l; a02h ^= d0h; a03l ^= d0l; a03h ^= d0h; a04l ^= d0l; a04h ^= d0h; \
    a10l ^= d1l; a10h ^= d1h; a11l ^= d1l; a11h ^= d1h; a12l ^= d1l; a12h ^= d1h; a13l ^= d1l; a13h ^= d1h; a14l ^= d1l; a14h ^= d1h; \
    a20l ^= d2l; a20h ^= d2h; a21l ^= d2l; a21h ^= d2h; a22l ^= d2l; a22h ^= d2h; a23l ^= d2l; a23h ^= d2h; a24l ^= d2l; a24h ^= d2h; \
    a30l ^= d3l; a30h ^= d3h; a31l ^= d3l; a31h ^= d3h; a32l ^= d3l; a32h ^= d3h; a33l ^= d3l; a33h ^= d3h; a34l ^= d3l; a34h ^= d3h; \
    a40l ^= d4l; a40h ^= d4h; a41l ^= d4l; a41h ^= d4h; a42l ^= d4l; a42h ^= d4h; a43l ^= d4l; a43h ^= d4h; a44l ^= d4l; a44h ^= d4h; \
    uint b00l = a00l; uint b00h = a00h; \
    uint b13l, b13h; ROTL64P(b13l, b13h, a01l, a01h, 36); \
    uint b21l, b21h; ROTL64P(b21l, b21h, a02l, a02h, 3); \
    uint b34l, b34h; ROTL64P(b34l, b34h, a03l, a03h, 41); \
    uint b42l, b42h; ROTL64P(b42l, b42h, a04l, a04h, 18); \
    uint b02l, b02h; ROTL64P(b02l, b02h, a10l, a10h, 1); \
    uint b10l, b10h; ROTL64P(b10l, b10h, a11l, a11h, 44); \
    uint b23l, b23h; ROTL64P(b23l, b23h, a12l, a12h, 10); \
    uint b31l, b31h; ROTL64P(b31l, b31h, a13l, a13h, 45); \
    uint b44l, b44h; ROTL64P(b44l, b44h, a14l, a14h, 2); \
    uint b04l, b04h; ROTL64P(b04l, b04h, a20l, a20h, 62); \
    uint b12l, b12h; ROTL64P(b12l, b12h, a21l, a21h, 6); \
    uint b20l, b20h; ROTL64P(b20l, b20h, a22l, a22h, 43); \
    uint b33l, b33h; ROTL64P(b33l, b33h, a23l, a23h, 15); \
    uint b41l, b41h; ROTL64P(b41l, b41h, a24l, a24h, 61); \
    uint b01l, b01h; ROTL64P(b01l, b01h, a30l, a30h, 28); \
    uint b14l, b14h; ROTL64P(b14l, b14h, a31l, a31h, 55); \
    uint b22l, b22h; ROTL64P(b22l, b22h, a32l, a32h, 25); \
    uint b30l, b30h; ROTL64P(b30l, b30h, a33l, a33h, 21); \
    uint b43l, b43h; ROTL64P(b43l, b43h, a34l, a34h, 56); \
    uint b03l, b03h; ROTL64P(b03l, b03h, a40l, a40h, 27); \
    uint b11l, b11h; ROTL64P(b11l, b11h, a41l, a41h, 20); \
    uint b24l, b24h; ROTL64P(b24l, b24h, a42l, a42h, 39); \
    uint b32l, b32h; ROTL64P(b32l, b32h, a43l, a43h, 8); \
    uint b40l, b40h; ROTL64P(b40l, b40h, a44l, a44h, 14); \
    a00l = b00l ^ (~b10l & b20l); a00h = b00h ^ (~b10h & b20h); \
    a01l = b01l ^ (~b11l & b21l); a01h = b01h ^ (~b11h & b21h); \
    a02l = b02l ^ (~b12l & b22l); a02h = b02h ^ (~b12h & b22h); \
    a03l = b03l ^ (~b13l & b23l); a03h = b03h ^ (~b13h & b23h); \
    a04l = b04l ^ (~b14l & b24l); a04h = b04h ^ (~b14h & b24h); \
    a10l = b10l ^ (~b20l & b30l); a10h = b10h ^ (~b20h & b30h); \
    a11l = b11l ^ (~b21l & b31l); a11h = b11h ^ (~b21h & b31h); \
    a12l = b12l ^ (~b22l & b32l); a12h = b12h ^ (~b22h & b32h); \
    a13l = b13l ^ (~b23l & b33l); a13h = b13h ^ (~b23h & b33h); \
    a14l = b14l ^ (~b24l & b34l); a14h = b14h ^ (~b24h & b34h); \
    a20l = b20l ^ (~b30l & b40l); a20h = b20h ^ (~b30h & b40h); \
    a21l = b21l ^ (~b31l & b41l); a21h = b21h ^ (~b31h & b41h); \
    a22l = b22l ^ (~b32l & b42l); a22h = b22h ^ (~b32h & b42h); \
    a23l = b23l ^ (~b33l & b43l); a23h = b23h ^ (~b33h & b43h); \
    a24l = b24l ^ (~b34l & b44l); a24h = b24h ^ (~b34h & b44h); \
    a30l = b30l ^ (~b40l & b00l); a30h = b30h ^ (~b40h & b00h); \
    a31l = b31l ^ (~b41l & b01l); a31h = b31h ^ (~b41h & b01h); \
    a32l = b32l ^ (~b42l & b02l); a32h = b32h ^ (~b42h & b02h); \
    a33l = b33l ^ (~b43l & b03l); a33h = b33h ^ (~b43h & b03h); \
    a34l = b34l ^ (~b44l & b04l); a34h = b34h ^ (~b44h & b04h); \
    a40l = b40l ^ (~b00l & b10l); a40h = b40h ^ (~b00h & b10h); \
    a41l = b41l ^ (~b01l & b11l); a41h = b41h ^ (~b01h & b11h); \
    a42l = b42l ^ (~b02l & b12l); a42h = b42h ^ (~b02h & b12h); \
    a43l = b43l ^ (~b03l & b13l); a43h = b43h ^ (~b03h & b13h); \
    a44l = b44l ^ (~b04l & b14l); a44h = b44h ^ (~b04h & b14h); \
    a00l ^= (uint)(rc); a00h ^= (uint)((rc) >> 32); \
} while (0)
__kernel void pow_search(__global const ulong* state,
                         __global const uchar* target,
                         __global uint* out,
                         ulong begin, ulong count, uint tx_count, ulong grid) {
    uint s00l = (uint)state[0], s00h = (uint)(state[0] >> 32);
    uint s10l = (uint)state[1], s10h = (uint)(state[1] >> 32);
    uint s20l = (uint)state[2], s20h = (uint)(state[2] >> 32);
    uint s30l = (uint)state[3], s30h = (uint)(state[3] >> 32);
    uint s40l = (uint)state[4], s40h = (uint)(state[4] >> 32);
    uint s01l = (uint)state[5], s01h = (uint)(state[5] >> 32);
    uint s11l = (uint)state[6], s11h = (uint)(state[6] >> 32);
    uint s21l = (uint)state[7], s21h = (uint)(state[7] >> 32);
    uint s31l = (uint)state[8], s31h = (uint)(state[8] >> 32);
    uint s41l = (uint)state[9], s41h = (uint)(state[9] >> 32);
    uint s02l = (uint)state[10], s02h = (uint)(state[10] >> 32);
    uint s12l = (uint)state[11], s12h = (uint)(state[11] >> 32);
    uint s22l = (uint)state[12], s22h = (uint)(state[12] >> 32);
    uint s32l = (uint)state[13], s32h = (uint)(state[13] >> 32);
    uint s42l = (uint)state[14], s42h = (uint)(state[14] >> 32);
    uint s03l = (uint)state[15], s03h = (uint)(state[15] >> 32);
    uint s13l = (uint)state[16], s13h = (uint)(state[16] >> 32);
    uint s23l = (uint)state[17], s23h = (uint)(state[17] >> 32);
    uint s33l = (uint)state[18], s33h = (uint)(state[18] >> 32);
    uint s43l = (uint)state[19], s43h = (uint)(state[19] >> 32);
    uint s04l = (uint)state[20], s04h = (uint)(state[20] >> 32);
    uint s14l = (uint)state[21], s14h = (uint)(state[21] >> 32);
    uint s24l = (uint)state[22], s24h = (uint)(state[22] >> 32);
    uint s34l = (uint)state[23], s34h = (uint)(state[23] >> 32);
    uint s44l = (uint)state[24], s44h = (uint)(state[24] >> 32);
    ulong gid = get_global_id(0);
    for (ulong nonce = begin + gid; nonce < begin + count; nonce += grid) {
        if (out[2]) return;
        uint a00l = s00l, a10l = s10l, a20l = s20l, a30l = s30l, a40l = s40l;
        uint a00h = s00h, a10h = s10h, a20h = s20h, a30h = s30h, a40h = s40h;
        uint a01l = s01l, a11l = s11l, a21l = s21l, a31l = s31l, a41l = s41l;
        uint a01h = s01h, a11h = s11h, a21h = s21h, a31h = s31h, a41h = s41h;
        uint a02l = s02l, a12l = s12l, a22l = s22l, a32l = s32l, a42l = s42l;
        uint a02h = s02h, a12h = s12h, a22h = s22h, a32h = s32h, a42h = s42h;
        uint a03l = s03l, a13l = s13l, a23l = s23l, a33l = s33l, a43l = s43l;
        uint a03h = s03h, a13h = s13h, a23h = s23h, a33h = s33h, a43h = s43h;
        uint a04l = s04l, a14l = s14l, a24l = s24l, a34l = s34l, a44l = s44l;
        uint a04h = s04h, a14h = s14h, a24h = s24h, a34h = s34h, a44h = s44h;
        a00l ^= (uint)nonce;
        a00h ^= (uint)(nonce >> 32);
        a10l ^= tx_count;
        a10h ^= 0x06u; // stream byte 12 = lane 1 hi-half byte 0
        a31h ^= 0x80u << 24;
        KECCAK_ROUND32(0x0000000000000001UL);
        KECCAK_ROUND32(0x0000000000008082UL);
        KECCAK_ROUND32(0x800000000000808aUL);
        KECCAK_ROUND32(0x8000000080008000UL);
        KECCAK_ROUND32(0x000000000000808bUL);
        KECCAK_ROUND32(0x0000000080000001UL);
        KECCAK_ROUND32(0x8000000080008081UL);
        KECCAK_ROUND32(0x8000000000008009UL);
        KECCAK_ROUND32(0x000000000000008aUL);
        KECCAK_ROUND32(0x0000000000000088UL);
        KECCAK_ROUND32(0x0000000080008009UL);
        KECCAK_ROUND32(0x000000008000000aUL);
        KECCAK_ROUND32(0x000000008000808bUL);
        KECCAK_ROUND32(0x800000000000008bUL);
        KECCAK_ROUND32(0x8000000000008089UL);
        KECCAK_ROUND32(0x8000000000008003UL);
        KECCAK_ROUND32(0x8000000000008002UL);
        KECCAK_ROUND32(0x8000000000000080UL);
        KECCAK_ROUND32(0x000000000000800aUL);
        KECCAK_ROUND32(0x800000008000000aUL);
        KECCAK_ROUND32(0x8000000080008081UL);
        KECCAK_ROUND32(0x8000000000008080UL);
        KECCAK_ROUND32(0x0000000080000001UL);
        KECCAK_ROUND32(0x8000000080008008UL);
        uint w[50] = {a00l, a00h, a10l, a10h, a20l, a20h, a30l, a30h, a40l, a40h,
                      a01l, a01h, a11l, a11h, a21l, a21h, a31l, a31h, a41l, a41h,
                      a02l, a02h, a12l, a12h, a22l, a22h, a32l, a32h, a42l, a42h,
                      a03l, a03h, a13l, a13h, a23l, a23h, a33l, a33h, a43l, a43h,
                      a04l, a04h, a14l, a14h, a24l, a24h, a34l, a34h, a44l, a44h};
        uint greater = 0;
        for (uint i = 0; i < 64; i++) {
            uchar b = (uchar)(w[2 * (i >> 3) + ((i >> 2) & 1)] >> ((i & 3) * 8));
            uchar t = target[i];
            if (b < t) break;
            if (b > t) {
                greater = 1;
                break;
            }
        }
        if (!greater) {
            if (atomic_xchg(&out[2], 1u) == 0) {
                out[0] = (uint)(nonce & 0xffffffffu);
                out[1] = (uint)(nonce >> 32);
            }
            return;
        }
    }
}
)CLC";

const char* kKernelSourceReg = R"CLC(
static ulong rotl64(ulong x, uint n) {
    uint s = n & 63;
    return (x << s) | (x >> ((64 - s) & 63));
}
#define KECCAK_ROUND(rc) do { \
    ulong c0 = a00 ^ a01 ^ a02 ^ a03 ^ a04; \
    ulong c1 = a10 ^ a11 ^ a12 ^ a13 ^ a14; \
    ulong c2 = a20 ^ a21 ^ a22 ^ a23 ^ a24; \
    ulong c3 = a30 ^ a31 ^ a32 ^ a33 ^ a34; \
    ulong c4 = a40 ^ a41 ^ a42 ^ a43 ^ a44; \
    ulong d0 = c4 ^ rotl64(c1, 1); \
    ulong d1 = c0 ^ rotl64(c2, 1); \
    ulong d2 = c1 ^ rotl64(c3, 1); \
    ulong d3 = c2 ^ rotl64(c4, 1); \
    ulong d4 = c3 ^ rotl64(c0, 1); \
    a00 ^= d0; a01 ^= d0; a02 ^= d0; a03 ^= d0; a04 ^= d0; \
    a10 ^= d1; a11 ^= d1; a12 ^= d1; a13 ^= d1; a14 ^= d1; \
    a20 ^= d2; a21 ^= d2; a22 ^= d2; a23 ^= d2; a24 ^= d2; \
    a30 ^= d3; a31 ^= d3; a32 ^= d3; a33 ^= d3; a34 ^= d3; \
    a40 ^= d4; a41 ^= d4; a42 ^= d4; a43 ^= d4; a44 ^= d4; \
    ulong b00 = a00; \
    ulong b13 = rotl64(a01, 36); \
    ulong b21 = rotl64(a02, 3); \
    ulong b34 = rotl64(a03, 41); \
    ulong b42 = rotl64(a04, 18); \
    ulong b02 = rotl64(a10, 1); \
    ulong b10 = rotl64(a11, 44); \
    ulong b23 = rotl64(a12, 10); \
    ulong b31 = rotl64(a13, 45); \
    ulong b44 = rotl64(a14, 2); \
    ulong b04 = rotl64(a20, 62); \
    ulong b12 = rotl64(a21, 6); \
    ulong b20 = rotl64(a22, 43); \
    ulong b33 = rotl64(a23, 15); \
    ulong b41 = rotl64(a24, 61); \
    ulong b01 = rotl64(a30, 28); \
    ulong b14 = rotl64(a31, 55); \
    ulong b22 = rotl64(a32, 25); \
    ulong b30 = rotl64(a33, 21); \
    ulong b43 = rotl64(a34, 56); \
    ulong b03 = rotl64(a40, 27); \
    ulong b11 = rotl64(a41, 20); \
    ulong b24 = rotl64(a42, 39); \
    ulong b32 = rotl64(a43, 8); \
    ulong b40 = rotl64(a44, 14); \
    a00 = b00 ^ (~b10 & b20); \
    a01 = b01 ^ (~b11 & b21); \
    a02 = b02 ^ (~b12 & b22); \
    a03 = b03 ^ (~b13 & b23); \
    a04 = b04 ^ (~b14 & b24); \
    a10 = b10 ^ (~b20 & b30); \
    a11 = b11 ^ (~b21 & b31); \
    a12 = b12 ^ (~b22 & b32); \
    a13 = b13 ^ (~b23 & b33); \
    a14 = b14 ^ (~b24 & b34); \
    a20 = b20 ^ (~b30 & b40); \
    a21 = b21 ^ (~b31 & b41); \
    a22 = b22 ^ (~b32 & b42); \
    a23 = b23 ^ (~b33 & b43); \
    a24 = b24 ^ (~b34 & b44); \
    a30 = b30 ^ (~b40 & b00); \
    a31 = b31 ^ (~b41 & b01); \
    a32 = b32 ^ (~b42 & b02); \
    a33 = b33 ^ (~b43 & b03); \
    a34 = b34 ^ (~b44 & b04); \
    a40 = b40 ^ (~b00 & b10); \
    a41 = b41 ^ (~b01 & b11); \
    a42 = b42 ^ (~b02 & b12); \
    a43 = b43 ^ (~b03 & b13); \
    a44 = b44 ^ (~b04 & b14); \
    a00 ^= (rc); \
} while (0)
__kernel void pow_search(__global const ulong* state,
                         __global const uchar* target,
                         __global uint* out,
                         ulong begin, ulong count, uint tx_count, ulong grid) {
    const ulong s00 = state[0], s10 = state[1], s20 = state[2], s30 = state[3], s40 = state[4];
    const ulong s01 = state[5], s11 = state[6], s21 = state[7], s31 = state[8], s41 = state[9];
    const ulong s02 = state[10], s12 = state[11], s22 = state[12], s32 = state[13], s42 = state[14];
    const ulong s03 = state[15], s13 = state[16], s23 = state[17], s33 = state[18], s43 = state[19];
    const ulong s04 = state[20], s14 = state[21], s24 = state[22], s34 = state[23], s44 = state[24];
    ulong gid = get_global_id(0);
    for (ulong nonce = begin + gid; nonce < begin + count; nonce += grid) {
        if (out[2]) return;
        ulong a00 = s00, a10 = s10, a20 = s20, a30 = s30, a40 = s40;
        ulong a01 = s01, a11 = s11, a21 = s21, a31 = s31, a41 = s41;
        ulong a02 = s02, a12 = s12, a22 = s22, a32 = s32, a42 = s42;
        ulong a03 = s03, a13 = s13, a23 = s23, a33 = s33, a43 = s43;
        ulong a04 = s04, a14 = s14, a24 = s24, a34 = s34, a44 = s44;
        a00 ^= nonce;
        a10 ^= (ulong)tx_count;
        a10 ^= (ulong)0x06 << 32;
        a31 ^= (ulong)0x80 << 56;
        KECCAK_ROUND(0x0000000000000001UL);
        KECCAK_ROUND(0x0000000000008082UL);
        KECCAK_ROUND(0x800000000000808aUL);
        KECCAK_ROUND(0x8000000080008000UL);
        KECCAK_ROUND(0x000000000000808bUL);
        KECCAK_ROUND(0x0000000080000001UL);
        KECCAK_ROUND(0x8000000080008081UL);
        KECCAK_ROUND(0x8000000000008009UL);
        KECCAK_ROUND(0x000000000000008aUL);
        KECCAK_ROUND(0x0000000000000088UL);
        KECCAK_ROUND(0x0000000080008009UL);
        KECCAK_ROUND(0x000000008000000aUL);
        KECCAK_ROUND(0x000000008000808bUL);
        KECCAK_ROUND(0x800000000000008bUL);
        KECCAK_ROUND(0x8000000000008089UL);
        KECCAK_ROUND(0x8000000000008003UL);
        KECCAK_ROUND(0x8000000000008002UL);
        KECCAK_ROUND(0x8000000000000080UL);
        KECCAK_ROUND(0x000000000000800aUL);
        KECCAK_ROUND(0x800000008000000aUL);
        KECCAK_ROUND(0x8000000080008081UL);
        KECCAK_ROUND(0x8000000000008080UL);
        KECCAK_ROUND(0x0000000080000001UL);
        KECCAK_ROUND(0x8000000080008008UL);
        ulong s[25] = {a00, a10, a20, a30, a40, a01, a11, a21, a31, a41,
                       a02, a12, a22, a32, a42, a03, a13, a23, a33, a43,
                       a04, a14, a24, a34, a44};
        uint greater = 0;
        for (uint i = 0; i < 64; i++) {
            uchar b = (uchar)(s[i >> 3] >> ((i & 7) * 8));
            uchar t = target[i];
            if (b < t) break;
            if (b > t) {
                greater = 1;
                break;
            }
        }
        if (!greater) {
            if (atomic_xchg(&out[2], 1u) == 0) {
                out[0] = (uint)(nonce & 0xffffffffu);
                out[1] = (uint)(nonce >> 32);
            }
            return;
        }
    }
}
)CLC";

const char* kKernelSource = R"CLC(
static ulong rotl64(ulong x, uint n) {
    uint s = n & 63;
    return (x << s) | (x >> ((64 - s) & 63));
}
static void keccak_f1600(ulong* s) {
    const ulong RC[24] = {
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808aUL,
        0x8000000080008000UL, 0x000000000000808bUL, 0x0000000080000001UL,
        0x8000000080008081UL, 0x8000000000008009UL, 0x000000000000008aUL,
        0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000aUL,
        0x000000008000808bUL, 0x800000000000008bUL, 0x8000000000008089UL,
        0x8000000000008003UL, 0x8000000000008002UL, 0x8000000000000080UL,
        0x000000000000800aUL, 0x800000008000000aUL, 0x8000000080008081UL,
        0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL};
    const uint R[5][5] = {
        {0, 36, 3, 41, 18}, {1, 44, 10, 45, 2}, {62, 6, 43, 15, 61},
        {28, 55, 25, 21, 56}, {27, 20, 39, 8, 14}};
    for (uint round = 0; round < 24; round++) {
        ulong C[5];
        ulong D[5];
        ulong B[25];
        for (uint x = 0; x < 5; x++)
            C[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        for (uint x = 0; x < 5; x++)
            D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
        for (uint x = 0; x < 5; x++)
            for (uint y = 0; y < 5; y++) s[x + 5 * y] ^= D[x];
        for (uint x = 0; x < 5; x++)
            for (uint y = 0; y < 5; y++)
                B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(s[x + 5 * y], R[x][y]);
        for (uint x = 0; x < 5; x++)
            for (uint y = 0; y < 5; y++)
                s[x + 5 * y] = B[x + 5 * y] ^
                               (~B[((x + 1) % 5) + 5 * y] & B[((x + 2) % 5) + 5 * y]);
        s[0] ^= RC[round];
    }
}
__kernel void pow_search(__global const ulong* state,
                         __global const uchar* target,
                         __global uint* out,
                         ulong begin, ulong count, uint tx_count, ulong grid) {
    ulong base[25];
    for (uint i = 0; i < 25; i++) base[i] = state[i];
    ulong gid = get_global_id(0);
    for (ulong nonce = begin + gid; nonce < begin + count; nonce += grid) {
        if (out[2]) return;
        ulong s[25];
        for (uint i = 0; i < 25; i++) s[i] = base[i];
        s[0] ^= nonce;
        s[1] ^= (ulong)tx_count;
        s[1] ^= (ulong)0x06 << 32;
        s[8] ^= (ulong)0x80 << 56;
        keccak_f1600(s);
        uint greater = 0;
        for (uint i = 0; i < 64; i++) {
            uchar b = (uchar)(s[i >> 3] >> ((i & 7) * 8));
            uchar t = target[i];
            if (b < t) break;
            if (b > t) {
                greater = 1;
                break;
            }
        }
        if (!greater) {
            if (atomic_xchg(&out[2], 1u) == 0) {
                out[0] = (uint)(nonce & 0xffffffffu);
                out[1] = (uint)(nonce >> 32);
            }
            return;
        }
    }
}
)CLC";

#if defined(_WIN32)
using LibHandle = HMODULE;
inline LibHandle load_opencl_lib() { return LoadLibraryA("OpenCL.dll"); }
inline void* lib_sym(LibHandle h, const char* name) {
    return reinterpret_cast<void*>(GetProcAddress(h, name));
}
#else
using LibHandle = void*;
inline LibHandle load_opencl_lib() { return dlopen("libOpenCL.so.1", RTLD_NOW); }
inline void* lib_sym(LibHandle h, const char* name) { return dlsym(h, name); }
#endif

typedef cl_int (*FnReleaseKernel)(cl_kernel);
typedef cl_int (*FnReleaseProgram)(cl_program);

struct GpuCtx {
    LibHandle lib = nullptr;
    cl_context ctx = nullptr;
    cl_command_queue queue = nullptr;
    cl_program prog = nullptr;
    cl_kernel kernel = nullptr;
    std::string device_name;
    uint64_t grid = 32768;
    // function pointers
    FnCreateBuffer create_buffer = nullptr;
    FnSetKernelArg set_arg = nullptr;
    FnEnqueueNDRange enqueue_nd = nullptr;
    FnEnqueueReadBuffer enqueue_read = nullptr;
    FnEnqueueWriteBuffer enqueue_write = nullptr;
    FnReleaseMemObject release_mem = nullptr;
    FnReleaseKernel release_kernel = nullptr;
    FnReleaseProgram release_program = nullptr;
};

bool launch_search(GpuCtx& g, const BlockHeader& tmpl, uint64_t begin, uint64_t count,
                   const std::atomic<bool>* abort_flag, uint64_t* found_nonce,
                   const Target* compare_target, uint64_t* tried_out) {
    uint64_t state[25];
    prefix_state(tmpl, state);
    cl_int err = CL_SUCCESS;
    cl_mem state_buf = g.create_buffer(g.ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR,
                                       sizeof(state), state, &err);
    if (!state_buf) return false;
    const Target& cmp_target = compare_target ? *compare_target : tmpl.target;
    cl_mem target_buf = g.create_buffer(g.ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, 64,
                                        const_cast<uint8_t*>(cmp_target.data()), &err);
    if (!target_buf) {
        g.release_mem(state_buf);
        return false;
    }
    cl_mem out_buf = g.create_buffer(g.ctx, CL_MEM_READ_WRITE, 16, nullptr, &err);
    if (!out_buf) {
        g.release_mem(state_buf);
        g.release_mem(target_buf);
        return false;
    }
    const uint32_t tx_count = tmpl.tx_count;
    const cl_ulong grid = g.grid;
    bool ok = true;
    ok = ok && g.set_arg(g.kernel, 0, sizeof(cl_mem), &state_buf) == CL_SUCCESS;
    ok = ok && g.set_arg(g.kernel, 1, sizeof(cl_mem), &target_buf) == CL_SUCCESS;
    ok = ok && g.set_arg(g.kernel, 2, sizeof(cl_mem), &out_buf) == CL_SUCCESS;
    ok = ok && g.set_arg(g.kernel, 5, sizeof(tx_count), &tx_count) == CL_SUCCESS;
    ok = ok && g.set_arg(g.kernel, 6, sizeof(grid), &grid) == CL_SUCCESS;
    const uint64_t batch_attempts = g.grid * 256;
    uint64_t offset = 0;
    bool found = false;
    while (ok && offset < count) {
        if (abort_flag && abort_flag->load(std::memory_order_relaxed)) break;
        const uint64_t batch = std::min(batch_attempts, count - offset);
        const cl_ulong batch_begin = begin + offset;
        const cl_ulong batch_count = batch;
        const uint32_t zeros[4] = {};
        ok = ok && g.enqueue_write(g.queue, out_buf, CL_TRUE_BOOL, 0, sizeof(zeros), zeros, 0,
                                   nullptr, nullptr) == CL_SUCCESS;
        ok = ok && g.set_arg(g.kernel, 3, sizeof(batch_begin), &batch_begin) == CL_SUCCESS;
        ok = ok && g.set_arg(g.kernel, 4, sizeof(batch_count), &batch_count) == CL_SUCCESS;
        const size_t global = static_cast<size_t>(g.grid);
        ok = ok && g.enqueue_nd(g.queue, g.kernel, 1, nullptr, &global, nullptr, 0, nullptr,
                                nullptr) == CL_SUCCESS;
        uint32_t out_words[4] = {};
        ok = ok && g.enqueue_read(g.queue, out_buf, CL_TRUE_BOOL, 0, sizeof(out_words), out_words,
                                  0, nullptr, nullptr) == CL_SUCCESS;
        if (ok && out_words[2]) {
            if (found_nonce) {
                *found_nonce = static_cast<uint64_t>(out_words[0]) |
                               (static_cast<uint64_t>(out_words[1]) << 32);
            }
            found = true;
            offset += batch;
            break;
        }
        offset += batch;
    }
    if (tried_out) *tried_out = offset;
    g.release_mem(state_buf);
    g.release_mem(target_buf);
    g.release_mem(out_buf);
    return found;
}

std::unique_ptr<GpuCtx> build_ctx() {
    if (const char* env = std::getenv("AURELIA_GPU")) {
        if (std::strcmp(env, "0") == 0) return nullptr;
    }
    if (!host_keccak_selfcheck()) {
        std::fprintf(stderr, "gpu_miner: host Keccak self-check failed\n");
        return nullptr;
    }
    auto g = std::make_unique<GpuCtx>();
    g->lib = load_opencl_lib();
    if (!g->lib) return nullptr;
    auto proc = [&](const char* name) -> void* { return lib_sym(g->lib, name); };
    auto get_platform_ids = reinterpret_cast<FnGetPlatformIDs>(proc("clGetPlatformIDs"));
    auto get_device_ids = reinterpret_cast<FnGetDeviceIDs>(proc("clGetDeviceIDs"));
    auto get_device_info = reinterpret_cast<FnGetDeviceInfo>(proc("clGetDeviceInfo"));
    auto get_platform_info = reinterpret_cast<FnGetPlatformInfo>(proc("clGetPlatformInfo"));
    auto create_context = reinterpret_cast<FnCreateContext>(proc("clCreateContext"));
    auto create_queue_props =
        reinterpret_cast<FnCreateQueueProps>(proc("clCreateCommandQueueWithProperties"));
    auto create_queue = reinterpret_cast<FnCreateQueue>(proc("clCreateCommandQueue"));
    auto create_program = reinterpret_cast<FnCreateProgram>(proc("clCreateProgramWithSource"));
    auto build_program = reinterpret_cast<FnBuildProgram>(proc("clBuildProgram"));
    auto get_build_info = reinterpret_cast<FnGetProgramBuildInfo>(proc("clGetProgramBuildInfo"));
    auto create_kernel = reinterpret_cast<FnCreateKernel>(proc("clCreateKernel"));
    g->create_buffer = reinterpret_cast<FnCreateBuffer>(proc("clCreateBuffer"));
    g->set_arg = reinterpret_cast<FnSetKernelArg>(proc("clSetKernelArg"));
    g->enqueue_nd = reinterpret_cast<FnEnqueueNDRange>(proc("clEnqueueNDRangeKernel"));
    g->enqueue_read = reinterpret_cast<FnEnqueueReadBuffer>(proc("clEnqueueReadBuffer"));
    g->enqueue_write = reinterpret_cast<FnEnqueueWriteBuffer>(proc("clEnqueueWriteBuffer"));
    g->release_mem = reinterpret_cast<FnReleaseMemObject>(proc("clReleaseMemObject"));
    g->release_kernel = reinterpret_cast<FnReleaseKernel>(proc("clReleaseKernel"));
    g->release_program = reinterpret_cast<FnReleaseProgram>(proc("clReleaseProgram"));
    if (!get_platform_ids || !get_device_ids || !get_device_info || !create_context ||
        !create_program || !build_program || !create_kernel || !g->create_buffer || !g->set_arg ||
        !g->enqueue_nd || !g->enqueue_read || !g->enqueue_write || !g->release_mem ||
        (!create_queue_props && !create_queue)) {
        std::fprintf(stderr, "gpu_miner: OpenCL exports missing\n");
        return nullptr;
    }
    cl_uint nplat = 0;
    if (get_platform_ids(0, nullptr, &nplat) != CL_SUCCESS || nplat == 0) return nullptr;
    std::vector<cl_platform_id> plats(nplat);
    if (get_platform_ids(nplat, plats.data(), nullptr) != CL_SUCCESS) return nullptr;
    cl_device_id dev = nullptr;
    std::string devname;
    uint32_t compute_units = 0;
    // Prefer an NVIDIA platform, else the first platform with a GPU device.
    for (int pass = 0; pass < 2 && !dev; ++pass) {
        for (cl_platform_id plat : plats) {
            char pname[256] = {};
            if (get_platform_info) {
                get_platform_info(plat, CL_PLATFORM_NAME_PARAM, sizeof(pname), pname, nullptr);
            }
            const bool is_nvidia = std::strstr(pname, "NVIDIA") != nullptr;
            if (pass == 0 && !is_nvidia) continue;
            cl_uint ndev = 0;
            if (get_device_ids(plat, CL_DEVICE_TYPE_GPU, 0, nullptr, &ndev) != CL_SUCCESS ||
                ndev == 0) {
                continue;
            }
            std::vector<cl_device_id> devs(ndev);
            if (get_device_ids(plat, CL_DEVICE_TYPE_GPU, ndev, devs.data(), nullptr) != CL_SUCCESS) {
                continue;
            }
            dev = devs[0];
            char dname[256] = {};
            get_device_info(dev, CL_DEVICE_NAME_PARAM, sizeof(dname), dname, nullptr);
            devname = dname;
            get_device_info(dev, CL_DEVICE_MAX_COMPUTE_UNITS, sizeof(compute_units),
                            &compute_units, nullptr);
            break;
        }
    }
    if (!dev) return nullptr;
    cl_int err = CL_SUCCESS;
    g->ctx = create_context(nullptr, 1, &dev, nullptr, nullptr, &err);
    if (!g->ctx) return nullptr;
    if (create_queue_props) {
        g->queue = create_queue_props(g->ctx, dev, nullptr, &err);
    }
    if (!g->queue && create_queue) {
        g->queue = create_queue(g->ctx, dev, 0, &err);
    }
    if (!g->queue) return nullptr;
    const uint64_t want_grid = static_cast<uint64_t>(compute_units ? compute_units : 16) * 2048;
    g->grid = want_grid < 4096 ? 4096 : (want_grid > 262144 ? 262144 : want_grid);
    if (const char* ge = std::getenv("AURELIA_GPU_GRID")) {
        const long v = std::strtol(ge, nullptr, 10);
        if (v >= 256) g->grid = static_cast<uint64_t>(v);
    }
    // Try kernels in order: register-resident first (F75), array-state
    // fallback (F71). Each candidate must build AND pass the device
    // self-check (found nonce verifies under the canonical CPU hash).
    struct KernelCandidate {
        const char* source;
        const char* tag;
    };
    const KernelCandidate candidates[] = {{kKernelSource32, "reg32"},
                                              {kKernelSourceReg, "reg"},
                                              {kKernelSource, "array"}};
    bool kernel_ready = false;
    for (const KernelCandidate& cand : candidates) {
        const char* src = cand.source;
        const size_t srclen = std::strlen(src);
        g->prog = create_program(g->ctx, 1, &src, &srclen, &err);
        if (!g->prog) continue;
        if (build_program(g->prog, 1, &dev, "", nullptr, nullptr) != CL_SUCCESS) {
            if (get_build_info) {
                size_t loglen = 0;
                get_build_info(g->prog, dev, CL_PROGRAM_BUILD_LOG, 0, nullptr, &loglen);
                if (loglen > 1) {
                    std::vector<char> log(loglen);
                    get_build_info(g->prog, dev, CL_PROGRAM_BUILD_LOG, loglen, log.data(), nullptr);
                    std::fprintf(stderr, "gpu_miner: kernel [%s] build failed: %s\n", cand.tag,
                                 log.data());
                }
            }
            if (g->release_program) g->release_program(g->prog);
            g->prog = nullptr;
            continue;
        }
        g->kernel = create_kernel(g->prog, "pow_search", &err);
        if (!g->kernel) {
            if (g->release_program) g->release_program(g->prog);
            g->prog = nullptr;
            continue;
        }
        // Device self-check: a ~1/65536 target over 2M attempts must
        // yield a nonce that also meets the target canonically.
        BlockHeader th;
        th.version = kBlockVersion1;
        th.previous_hash.fill(0xab);
        th.merkle_root.fill(0xcd);
        th.timestamp = 1735689600ULL;
        th.tx_count = 1;
        th.target.fill(0xff);
        th.target[0] = 0x00;
        th.target[1] = 0x00;
        uint64_t found_nonce = 0;
        const bool found = launch_search(*g, th, 0, 2000000, nullptr, &found_nonce, nullptr, nullptr);
        bool canon_ok = false;
        if (found) {
            BlockHeader hn = th;
            hn.nonce = found_nonce;
            canon_ok = hash_meets_target(hn.hash(), th.target);
        }
        if (found && canon_ok) {
            g->device_name = devname + " [" + cand.tag + "]";
            kernel_ready = true;
            break;
        }
        std::fprintf(stderr, "gpu_miner: kernel [%s] self-check failed, trying next\n", cand.tag);
        if (g->release_kernel) g->release_kernel(g->kernel);
        if (g->release_program) g->release_program(g->prog);
        g->kernel = nullptr;
        g->prog = nullptr;
    }
    if (!kernel_ready) return nullptr;
    return g;
}

GpuCtx* gpu_ctx() {
    static std::once_flag once;
    static std::unique_ptr<GpuCtx> ctx;
    std::call_once(once, [&] { ctx = build_ctx(); });
    return ctx.get();
}

} // namespace

bool gpu_miner_available() { return gpu_ctx() != nullptr; }

const char* gpu_miner_device_name() {
    GpuCtx* g = gpu_ctx();
    return g ? g->device_name.c_str() : "";
}

bool gpu_search_range(const BlockHeader& tmpl, uint64_t begin, uint64_t count,
                      const std::atomic<bool>* abort_flag, uint64_t* found_nonce) {
    GpuCtx* g = gpu_ctx();
    if (!g) return false;
    return launch_search(*g, tmpl, begin, count, abort_flag, found_nonce, nullptr, nullptr);
}

bool gpu_search_range_for_target(const BlockHeader& tmpl, const Target& compare_target,
                                 uint64_t begin, uint64_t count,
                                 const std::atomic<bool>* abort_flag,
                                 uint64_t* found_nonce) {
    GpuCtx* g = gpu_ctx();
    if (!g) return false;
    return launch_search(*g, tmpl, begin, count, abort_flag, found_nonce, &compare_target,
                         nullptr);
}

} // namespace aurelia

#else // !_WIN32 && !__linux__

namespace aurelia {
bool gpu_miner_available() { return false; }
const char* gpu_miner_device_name() { return ""; }
bool gpu_search_range(const BlockHeader&, uint64_t, uint64_t, const std::atomic<bool>*,
                      uint64_t*) {
    return false;
}
bool gpu_search_range_for_target(const BlockHeader&, const Target&, uint64_t, uint64_t,
                                 const std::atomic<bool>*, uint64_t*) {
    return false;
}
} // namespace aurelia

#endif
