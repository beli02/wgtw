#include "protected_file.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace wgtw::runtime {
namespace {
    struct Descriptor {
        int value;
        ~Descriptor()
        {
            if (value >= 0)
                ::close(value);
        }
    };
}
FileResult read_private_file(const std::string& path, std::size_t cap)
{
    if (path.empty() || path.find('\0') != path.npos || cap == 0 || cap > 131072)
        return { FileError::file, {} };
    Descriptor fd { ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) };
    if (fd.value < 0)
        return { FileError::file, {} };
    struct stat before {};
    if (::fstat(fd.value, &before) != 0 || !S_ISREG(before.st_mode) || before.st_size <= 0)
        return { FileError::file, {} };
    if (before.st_uid != ::geteuid() || (before.st_mode & 0077) != 0)
        return { FileError::permission, {} };
    if (static_cast<std::uintmax_t>(before.st_size) > cap)
        return { FileError::limit, {} };
    std::string data;
    std::array<char, 2048> buffer {};
    while (data.size() <= cap) {
        auto count = ::read(fd.value, buffer.data(), std::min(buffer.size(), cap + 1 - data.size()));
        if (count < 0 && errno == EINTR)
            continue;
        if (count < 0)
            return { FileError::file, {} };
        if (count == 0)
            break;
        data.append(buffer.data(), static_cast<std::size_t>(count));
    }
    if (data.size() > cap)
        return { FileError::limit, {} };
    struct stat after {};
    if (::fstat(fd.value, &after) != 0 || after.st_size != static_cast<off_t>(data.size()) || after.st_size != before.st_size || after.st_uid != ::geteuid() || (after.st_mode & 0077) != 0)
        return { FileError::file, {} };
    return { FileError::none, std::move(data) };
}
}
