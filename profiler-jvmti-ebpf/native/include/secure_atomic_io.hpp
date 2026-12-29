#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <linux/fs.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#pragma GCC visibility push(hidden)
namespace mazewall::profiler::secure_io {

inline bool write_all(int fd, const std::uint8_t* data, std::size_t size) noexcept {
    std::size_t written = 0;
    while (written < size) {
        const auto count = ::write(fd, data + written, size - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            if (count == 0) errno = EIO;
            return false;
        }
        written += static_cast<std::size_t>(count);
    }
    return true;
}

template <typename WriterFn>
inline bool write_file_atomic_with(
    const std::string& destination,
    WriterFn&& writer,
    bool unlink_on_error = true,
    bool simulate_close_error = false,
    unsigned* rename_attempts = nullptr,
    bool noreplace = false,
    bool require_absolute = false) noexcept {
    int dir_fd = -1;
    int fd = -1;
    std::string tmp_name;
    try {
        if (destination.empty()) {
            errno = EINVAL;
            return false;
        }
        if (require_absolute && destination.front() != '/') {
            errno = EINVAL;
            return false;
        }
        const auto slash = destination.rfind('/');
        const std::string dir_path =
            (slash == std::string::npos) ? "." : (slash == 0 ? "/" : destination.substr(0, slash));
        const std::string base_name =
            (slash == std::string::npos) ? destination : destination.substr(slash + 1);
        if (base_name.empty() || base_name == "." || base_name == "..") {
            errno = EINVAL;
            return false;
        }
        tmp_name =
            base_name + "." + std::to_string(::getpid()) + "." +
            std::to_string(static_cast<long>(::syscall(SYS_gettid))) + ".tmp";

        dir_fd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dir_fd < 0) return false;

        struct stat st{};
        if (::fstat(dir_fd, &st) != 0) {
            const int saved = errno;
            (void)::close(dir_fd);
            dir_fd = -1;
            errno = saved;
            return false;
        }
        if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 0022) != 0) {
            (void)::close(dir_fd);
            dir_fd = -1;
            errno = EPERM;
            return false;
        }

        fd = ::openat(dir_fd, tmp_name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) {
            const int saved = errno;
            (void)::close(dir_fd);
            dir_fd = -1;
            errno = saved;
            return false;
        }

        bool ok = writer(fd);
        if (ok && ::fsync(fd) != 0) ok = false;
        const int write_errno = errno;
        const int close_rc = ::close(fd);
        fd = -1;
        if ((close_rc != 0 || simulate_close_error) && ok) {
            const int close_errno = simulate_close_error ? EIO : errno;
            if (unlink_on_error) (void)::unlinkat(dir_fd, tmp_name.c_str(), 0);
            (void)::close(dir_fd);
            dir_fd = -1;
            errno = close_errno;
            return false;
        }
        if (!ok) {
            if (unlink_on_error) (void)::unlinkat(dir_fd, tmp_name.c_str(), 0);
            (void)::close(dir_fd);
            dir_fd = -1;
            errno = write_errno;
            return false;
        }
        if (rename_attempts != nullptr) ++(*rename_attempts);
        const int rename_rc = noreplace
            ? static_cast<int>(::syscall(
                  SYS_renameat2,
                  dir_fd,
                  tmp_name.c_str(),
                  dir_fd,
                  base_name.c_str(),
                  static_cast<unsigned int>(RENAME_NOREPLACE)))
            : ::renameat(dir_fd, tmp_name.c_str(), dir_fd, base_name.c_str());
        if (rename_rc != 0) {
            const int rename_errno = errno;
            if (unlink_on_error) (void)::unlinkat(dir_fd, tmp_name.c_str(), 0);
            (void)::close(dir_fd);
            dir_fd = -1;
            errno = rename_errno;
            return false;
        }
        (void)::fsync(dir_fd);
        (void)::close(dir_fd);
        dir_fd = -1;
        return true;
    } catch (...) {
        if (fd >= 0) {
            (void)::close(fd);
            if (dir_fd >= 0 && unlink_on_error && !tmp_name.empty()) {
                (void)::unlinkat(dir_fd, tmp_name.c_str(), 0);
            }
        }
        if (dir_fd >= 0) (void)::close(dir_fd);
        errno = ENOMEM;
        return false;
    }
}

inline bool write_file_atomic_secure(
    const std::string& destination,
    const std::uint8_t* data,
    std::size_t size,
    bool unlink_on_error = true,
    bool simulate_close_error = false,
    unsigned* rename_attempts = nullptr,
    bool noreplace = false,
    bool require_absolute = false) noexcept {
    return write_file_atomic_with(
        destination,
        [data, size](int fd) noexcept { return write_all(fd, data, size); },
        unlink_on_error,
        simulate_close_error,
        rename_attempts,
        noreplace,
        require_absolute);
}

}  // namespace mazewall::profiler::secure_io
#pragma GCC visibility pop
