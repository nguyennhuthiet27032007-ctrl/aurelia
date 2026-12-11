#include "mining/gpu_miner.h"

#if defined(_WIN32)

#include <windows.h>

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

struct GpuCtx {
    HMODULE lib = nullptr;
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
};

bool launch_search(GpuCtx& g, const BlockHeader& tmpl, uint64_t begin, uint64_t count,
                   const std::atomic<bool>* abort_flag, uint64_t* found_nonce,
                   uint64_t* tried_out) {
    uint64_t state[25];
    prefix_state(tmpl, state);
    cl_int err = CL_SUCCESS;
    cl_mem state_buf = g.create_buffer(g.ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR,
                                       sizeof(state), state, &err);
    if (!state_buf) return false;
    cl_mem target_buf = g.create_buffer(g.ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, 64,
                                        const_cast<uint8_t*>(tmpl.target.data()), &err);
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
    g->lib = LoadLibraryA("OpenCL.dll");
    if (!g->lib) return nullptr;
    auto proc = [&](const char* name) -> FARPROC { return GetProcAddress(g->lib, name); };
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
    const char* src = kKernelSource;
    const size_t srclen = std::strlen(src);
    g->prog = create_program(g->ctx, 1, &src, &srclen, &err);
    if (!g->prog) return nullptr;
    if (build_program(g->prog, 1, &dev, "", nullptr, nullptr) != CL_SUCCESS) {
        if (get_build_info) {
            size_t loglen = 0;
            get_build_info(g->prog, dev, CL_PROGRAM_BUILD_LOG, 0, nullptr, &loglen);
            if (loglen > 1) {
                std::vector<char> log(loglen);
                get_build_info(g->prog, dev, CL_PROGRAM_BUILD_LOG, loglen, log.data(), nullptr);
                std::fprintf(stderr, "gpu_miner: kernel build failed: %s\n", log.data());
            }
        }
        return nullptr;
    }
    g->kernel = create_kernel(g->prog, "pow_search", &err);
    if (!g->kernel) return nullptr;
    const uint64_t want_grid = static_cast<uint64_t>(compute_units ? compute_units : 16) * 2048;
    g->grid = want_grid < 4096 ? 4096 : (want_grid > 262144 ? 262144 : want_grid);
    g->device_name = devname;
    // Device self-check: a ~1/65536 target over 2M attempts must yield a
    // nonce that also meets the target under the canonical CPU hash.
    {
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
        const bool found = launch_search(*g, th, 0, 2000000, nullptr, &found_nonce, nullptr);
        bool canon_ok = false;
        if (found) {
            BlockHeader hn = th;
            hn.nonce = found_nonce;
            canon_ok = hash_meets_target(hn.hash(), th.target);
        }
        if (!found || !canon_ok) {
            std::fprintf(stderr, "gpu_miner: device self-check failed\n");
            return nullptr;
        }
    }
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
    return launch_search(*g, tmpl, begin, count, abort_flag, found_nonce, nullptr);
}

} // namespace aurelia

#else // !_WIN32

namespace aurelia {
bool gpu_miner_available() { return false; }
const char* gpu_miner_device_name() { return ""; }
bool gpu_search_range(const BlockHeader&, uint64_t, uint64_t, const std::atomic<bool>*,
                      uint64_t*) {
    return false;
}
} // namespace aurelia

#endif
