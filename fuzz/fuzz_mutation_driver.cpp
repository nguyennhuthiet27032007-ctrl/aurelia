// Corpus-driven mutation fuzz driver for the Aurelia deserializers.
//
// libFuzzer/AFL++ are unavailable on the x86_64-w64-windows-gnu target
// (clang: "unsupported option '-fsanitize=fuzzer'"), so this driver provides
// the fallback used on Windows/MinGW: deterministic pseudo-random mutations
// (bit flips, truncation, extension, chunk overwrite) of seed files under
// ASan/UBSan. It exercises the same entry points as the libFuzzer harness in
// fuzz_deserialize.cpp plus locking-script parsing.
//
// Usage: fuzz_mutation_driver <corpus_dir> <iterations>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "net/protocol.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"

using namespace aurelia;

static uint64_t rng_state = 0x123456789abcdefULL;

static uint64_t rng() { // splitmix64
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void exercise(const Bytes& bytes) {
    Transaction tx;
    (void)tx.deserialize_full(bytes);
    Transaction tx2;
    (void)tx2.deserialize_no_witness(bytes);
    Block block;
    (void)block.deserialize(bytes);
    NetMessage msg;
    std::string err;
    (void)decode_message(bytes, msg, err);
    HelloPayload hello;
    (void)decode_hello(bytes, hello);
    ParsedLockingScript parsed;
    (void)parse_p2sig_locking_script(bytes, parsed);
}

static Bytes mutate(Bytes data) {
    const int ops = 1 + static_cast<int>(rng() % 4);
    for (int i = 0; i < ops; ++i) {
        if (data.empty()) break;
        switch (rng() % 4) {
            case 0: { // bit flips
                const int flips = 1 + static_cast<int>(rng() % 8);
                for (int f = 0; f < flips; ++f) {
                    const size_t pos = static_cast<size_t>(rng() % data.size());
                    data[pos] ^= static_cast<uint8_t>(1u << (rng() % 8));
                }
                break;
            }
            case 1: // truncate
                data.resize(static_cast<size_t>(rng() % (data.size() + 1)));
                break;
            case 2: { // extend with random bytes
                const size_t extra = static_cast<size_t>(rng() % 64);
                for (size_t k = 0; k < extra; ++k) data.push_back(static_cast<uint8_t>(rng()));
                break;
            }
            default: { // overwrite a chunk with random bytes
                const size_t pos = static_cast<size_t>(rng() % data.size());
                const size_t len = 1 + static_cast<size_t>(rng() % 32);
                for (size_t k = 0; k < len && pos + k < data.size(); ++k) {
                    data[pos + k] = static_cast<uint8_t>(rng());
                }
                break;
            }
        }
    }
    return data;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <corpus_dir> <iterations>\n", argv[0]);
        return 2;
    }
    std::vector<Bytes> seeds;
    for (const auto& entry : std::filesystem::directory_iterator(argv[1])) {
        if (!entry.is_regular_file()) continue;
        std::ifstream in(entry.path(), std::ios::binary);
        Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (!data.empty()) seeds.push_back(std::move(data));
    }
    if (seeds.empty()) {
        std::fprintf(stderr, "no seed files in %s\n", argv[1]);
        return 2;
    }
    const long long iterations = std::stoll(argv[2]);
    for (long long i = 0; i < iterations; ++i) {
        Bytes data = seeds[static_cast<size_t>(rng() % seeds.size())];
        exercise(data);
        exercise(mutate(std::move(data)));
    }
    std::printf("mutation fuzz iterations=%lld done (seeds=%zu)\n", iterations, seeds.size());
    return 0;
}
