#include "primitives/outpoint.h"

namespace aurelia {

void OutPoint::serialize(Writer& w) const {
    w.bytes(txid);
    w.u32(index);
}

bool OutPoint::deserialize(Reader& r, OutPoint& out) {
    if (!r.bytes_into(out.txid)) return false;
    out.index = r.u32();
    return true;
}

} // namespace aurelia
