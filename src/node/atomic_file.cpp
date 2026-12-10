#include "node/atomic_file.h"

#include <filesystem>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace aurelia {

namespace {
void clear_readonly(const std::string& path) {
    std::error_code ec;
    std::filesystem::permissions(
        path,
        std::filesystem::perms::owner_write | std::filesystem::perms::group_write |
            std::filesystem::perms::others_write,
        std::filesystem::perm_options::add, ec);
}
} // namespace

bool write_file_atomic(const std::string& path, const Bytes& data, std::string& err) {
    const std::string tmp = path + ".tmp";
    const std::string bak = path + ".bak";
#ifdef _WIN32
    int fd = ::_open(tmp.c_str(), _O_CREAT | _O_TRUNC | _O_WRONLY | _O_BINARY, 0666);
    if (fd < 0) {
        // A stale tmp left read-only by an interrupted older write must not
        // block every future save: drop it and retry once.
        std::error_code rec;
        clear_readonly(tmp);
        std::filesystem::remove(tmp, rec);
        fd = ::_open(tmp.c_str(), _O_CREAT | _O_TRUNC | _O_WRONLY | _O_BINARY, 0666);
    }
#else
    int fd = ::open(tmp.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) {
        std::error_code rec;
        clear_readonly(tmp);
        std::filesystem::remove(tmp, rec);
        fd = ::open(tmp.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
    }
#endif
    if (fd < 0) {
        err = "cannot open atomic tmp file: " + tmp;
        return false;
    }
    size_t written = 0;
    while (written < data.size()) {
#ifdef _WIN32
        const int n = ::_write(fd, data.data() + written,
                               static_cast<unsigned>(data.size() - written));
#else
        const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
#endif
        if (n <= 0) {
            err = "atomic tmp write failed";
#ifdef _WIN32
            ::_close(fd);
#else
            ::close(fd);
#endif
            return false;
        }
        written += static_cast<size_t>(n);
    }
#ifdef _WIN32
    const int sync_rc = ::_commit(fd);
    ::_close(fd);
#else
    const int sync_rc = ::fsync(fd);
    ::close(fd);
#endif
    if (sync_rc != 0) {
        err = "atomic tmp sync failed";
        return false;
    }
    std::error_code ec;
    if (std::filesystem::exists(path, ec)) {
        clear_readonly(path);
        clear_readonly(bak);
        std::filesystem::remove(bak, ec);
        ec.clear();
        std::filesystem::rename(path, bak, ec);
        if (ec) {
            err = "cannot rotate file to backup: " + ec.message();
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        err = "cannot install atomic file: " + ec.message();
        return false;
    }
#ifndef _WIN32
    // Best-effort directory durability so the rename itself survives a
    // power loss (POSIX). Windows has no equivalent portable idiom here;
    // the .bak generation still protects the previous contents.
    {
        const auto parent = std::filesystem::path(path).parent_path();
        const int dfd = ::open(parent.empty() ? "." : parent.c_str(), O_RDONLY);
        if (dfd >= 0) {
            (void)::fsync(dfd);
            ::close(dfd);
        }
    }
#endif
    return true;
}

} // namespace aurelia
