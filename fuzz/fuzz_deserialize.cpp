#include <cstddef>
#include <cstdint>

#include "primitives/block.h"
#include "primitives/transaction.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    aurelia::Bytes bytes(data, data + size);
    aurelia::Transaction tx;
    (void)tx.deserialize_full(bytes);
    aurelia::Transaction tx2;
    (void)tx2.deserialize_no_witness(bytes);
    aurelia::Block block;
    (void)block.deserialize(bytes);
    return 0;
}
