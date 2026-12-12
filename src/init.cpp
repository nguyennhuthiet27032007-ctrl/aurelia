#include "init.h"

#include "crypto/hash.h"

namespace aurelia {

bool app_init() {
    ensure_crypto_init();
    return true;
}

const char* app_version() { return "1.0.0-rc2"; }

} // namespace aurelia
