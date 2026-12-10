#include "init.h"

#include "crypto/hash.h"

namespace aurelia {

bool app_init() {
    ensure_crypto_init();
    return true;
}

const char* app_version() { return "0.1.0-spec"; }

} // namespace aurelia
