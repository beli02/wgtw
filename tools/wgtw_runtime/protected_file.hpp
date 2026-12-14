#pragma once
#include <cstddef>
#include <string>

namespace wgtw::runtime {
enum class FileError { none,
                       file,
                       permission,
                       limit };
struct FileResult {
    FileError error = FileError::none;
    std::string data;
};
// POSIX operator files only. No followed leaf symlink; nonregular input must
// not block open before fstat. Results never include paths or OS error text.
FileResult read_private_file(const std::string& path, std::size_t cap);
}
