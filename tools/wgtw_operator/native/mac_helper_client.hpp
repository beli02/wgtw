// Operator-side client for the wgtw_mac_helper daemon (app mode). One
// bounded request per activation; no credential ever crosses this channel
// (the manifest is already staged under the caller's own private directory
// and digest-bound).
#pragma once
#include <nlohmann/json.hpp>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "mac_helper_protocol.hpp"

namespace wgtw::mac_helper {
using Json = nlohmann::json;
namespace fs = std::filesystem;

struct FdGuard {
    int value;
    explicit FdGuard(int fd) : value(fd) {}
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    ~FdGuard() { if (value >= 0) ::close(value); }
};

struct ActivationResponse {
    bool ok = false;
    Json payload;
};

// Sends "activate <manifest> <digest>" and reads one bounded JSON line.
// Throws a descriptive std::runtime_error on transport or protocol failure;
// a helper-reported error is returned with ok=false and its payload intact.
inline ActivationResponse activate(const fs::path& socket_path, const std::string& request_line,
                                   std::chrono::seconds timeout = kClientTimeout) {
    if (!valid_request_line(request_line))
        throw std::runtime_error("helper_request_rejected_locally");
    const int raw = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (raw < 0)
        throw std::runtime_error("helper_socket_create_failed");
    FdGuard fd(raw);
    if (fd.value < 0)
        throw std::runtime_error("helper_socket_create_failed");
    timeval wait{};
    wait.tv_sec = static_cast<long>(timeout.count());
    setsockopt(fd.value, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
    setsockopt(fd.value, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof(wait));
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto path = socket_path.string();
    if (path.size() >= sizeof(address.sun_path))
        throw std::runtime_error("helper_socket_path_too_long");
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    if (connect(fd.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
        throw std::runtime_error(std::string("helper_connect_failed:") + std::strerror(errno));
    const auto line = request_line + "\n";
    std::size_t offset = 0;
    while (offset < line.size()) {
        const auto size = write(fd.value, line.data() + offset, line.size() - offset);
        if (size < 0 && errno == EINTR) continue;
        if (size <= 0) throw std::runtime_error("helper_request_write_failed");
        offset += static_cast<std::size_t>(size);
    }
    std::string response;
    char buffer[512];
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (response.find('\n') == std::string::npos) {
        if (std::chrono::steady_clock::now() > deadline)
            throw std::runtime_error("helper_response_timeout");
        const auto size = read(fd.value, buffer, sizeof(buffer));
        if (size < 0 && errno == EINTR) continue;
        if (size <= 0)
            throw std::runtime_error(std::string("helper_response_unavailable errno=") +
                std::strerror(errno) + " partial=" + std::to_string(response.size()) +
                " [" + response + "]");
        response.append(buffer, static_cast<std::size_t>(size));
        if (response.size() > kLineLimit)
            throw std::runtime_error("helper_response_too_large");
    }
    ActivationResponse result;
    try {
        result.payload = Json::parse(response);
        result.ok = !result.payload.contains("error");
    } catch (...) {
        throw std::runtime_error("helper_response_invalid_json");
    }
    return result;
}

inline ActivationResponse activate(const fs::path& socket_path, const fs::path& manifest,
                                   const std::string& digest,
                                   std::chrono::seconds timeout = kClientTimeout) {
    return activate(socket_path, "activate " + manifest.string() + " " + digest, timeout);
}
}
