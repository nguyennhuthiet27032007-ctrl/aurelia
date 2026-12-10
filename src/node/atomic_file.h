#pragma once

// Shared durable-file helper for accumulator/manifest persistence (F58).
// Writes the payload to <path>.tmp, fsyncs it, rotates <path> to
// <path>.bak, then renames tmp into place (and fsyncs the parent directory
// on POSIX). A crash therefore leaves either the old complete file, the
// .bak generation, or a torn .tmp that loaders ignore — never a torn
// main file with a valid-looking name.

#include <string>

#include "util/bytes.h"

namespace aurelia {

bool write_file_atomic(const std::string& path, const Bytes& data, std::string& err);

} // namespace aurelia
