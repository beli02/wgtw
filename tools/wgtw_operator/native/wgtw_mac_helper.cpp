// Root-owned launchd daemon for the WGTW Mac app mode: one local unix
// socket, one bounded request per connection, exactly two verbs. The
// launchd-managed production configuration lives in a root-owned helper.json
// written by the admin-approved installer; the daemon never reads anything
// from user-writable locations except the operator's own staged manifest,
// which the shared mac_admin_core validation digest-binds and path-confines.
//
// activate: the identical staging/manifest/digest/route validation the
//   per-connection wgtw_mac_admin CLI performs, then the same privileged
//   activation (root-owned WireGuard binary, root-owned key/profile install,
//   forked leased interface, readiness handshake). Stopping stays with the
//   existing lease mechanism, which never needed privileges.
// status: reports the root-owned state.json of the leased interface.
//
// Test mode (--test-config): for unprivileged local verification only. The
// identical validation (caller uid, request bounds, manifest path pattern,
// digest binding, lease/key checks, route-conflict check, exclusive lock)
// runs, but no privileged activation, fork, or write happens; the response
// echoes the validated manifest summary. Production launchd never passes
// --test-config.
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include <cerrno>
#include <cstring>
#include <exception>
#include <fstream>
#include <iostream>
#include <string>

#include "mac_admin_core.hpp"
#include "mac_helper_protocol.hpp"

namespace {
using Json = nlohmann::json;
namespace fs = std::filesystem;
using namespace wgtw::mac_admin;
using namespace wgtw::mac_helper;

struct HelperConfig {
    uid_t allowed_uid = 0;
    fs::path base;
    fs::path socket;
    bool test_mode = false;
};

HelperConfig load_config(const fs::path& path, bool test_mode) {
    HelperConfig config;
    config.test_mode = test_mode;
    Json parsed;
    try {
        parsed = Json::parse(read_private(path, test_mode ? geteuid() : 0, 4096));
    } catch (...) {
        throw SetupError("helper_config_invalid");
    }
    require(parsed.contains("allowed_uid") && parsed.at("allowed_uid").is_number_unsigned(),
            "helper_config_uid");
    require(parsed.contains("base") && parsed.contains("socket"), "helper_config_paths");
    const auto base = parsed.at("base").get<std::string>();
    const auto socket = parsed.at("socket").get<std::string>();
    require(!base.empty() && base.front() == '/' && !socket.empty() && socket.front() == '/',
            "helper_config_absolute_paths");
    // Test mode confines every write to the configured base, which the test
    // owns; production requires the installed root-owned location.
    if (!test_mode) {
        require(base == (fs::path(kInstallDirectory) / "private").string(), "helper_config_base_fixed");
        require(socket == kDefaultSocket, "helper_config_socket_fixed");
        require(path == fs::path(base) / "helper.json", "helper_config_path_fixed");
        struct stat parent{};
        require(lstat(fs::path(kInstallDirectory).c_str(), &parent) == 0 &&
                    S_ISDIR(parent.st_mode) && parent.st_uid == 0 &&
                    (parent.st_mode & 0777) == 0755, "helper_socket_directory_invalid");
        directory(base, 0, false);
    }
    config.allowed_uid = parsed.at("allowed_uid").get<uid_t>();
    config.base = base;
    config.socket = socket;
    return config;
}

Json handle_request(const HelperConfig& config, const std::string& line) {
    require(valid_request_line(line), "invalid_request");
    const auto space = line.find(' ');
    const auto verb = line.substr(0, space);
    if (verb == "status") {
        const auto state_path = config.base / "run/state.json";
        if (!fs::exists(state_path)) return Json{{"state", "idle"}};
        return Json{{"state", "active"}, {"leased", Json::parse(read_private(state_path, 0, 4096))}};
    }
    // activate <manifest> <digest>
    const auto first = line.find(' ');
    const auto second = line.find(' ', first + 1);
    const auto manifest = fs::path(line.substr(first + 1, second - first - 1));
    const auto digest = line.substr(second + 1);
    // validate_activation enforces the caller's own staging layout (the
    // manifest path pattern embeds the desktop uid), the digest binding,
    // the route-conflict check and the exclusive setup lock.
    auto validated = validate_activation(manifest, digest, config.base, true,
                                         config.test_mode ? ::geteuid() : 0);
    require(validated.uid == config.allowed_uid, "caller_uid_not_approved");
    if (config.test_mode) {
        // No privileged work in test mode; release the lock on return.
        return Json{{"interface", "utun9"}, {"pid", 4242}, {"test_mode", true},
                    {"validated_uid", validated.uid}, {"stage", validated.stage.string()}};
    }
    return perform_activation(validated, config.base);
}

Json answer(const HelperConfig& config, int connection) {
    uid_t peer_uid = 0, peer_gid = 0;
    require(getpeereid(connection, &peer_uid, &peer_gid) == 0, "peer_identity_failed");
    if (peer_uid != config.allowed_uid && peer_uid != 0)
        return Json{{"error", "unauthorized_caller"}};
    std::string line;
    char buffer[512];
    for (;;) {
        const auto size = read(connection, buffer, sizeof(buffer));
        if (size < 0 && errno == EINTR) continue;
        if (size <= 0) break;
        line.append(buffer, static_cast<std::size_t>(size));
        if (line.size() > kLineLimit + 1) return Json{{"error", "request_too_large"}};
        const auto newline = line.find('\n');
        if (newline != std::string::npos) {
            line.resize(newline);
            break;
        }
    }
    if (config.test_mode)
        std::cerr << "test-mode request: [" << line << "]" << std::endl;
    try {
        const auto response = handle_request(config, line);
        if (config.test_mode)
            std::cerr << "test-mode response: " << response.dump() << std::endl;
        return response;
    } catch (const SetupError& error) {
        return Json{{"error", "activation_failed"}, {"reason", error.what()}};
    } catch (const Json::exception&) {
        return Json{{"error", "activation_failed"}, {"reason", "malformed_manifest"}};
    } catch (const std::exception&) {
        return Json{{"error", "activation_failed"}};
    }
}

void serve(const HelperConfig& config) {
    Fd server(socket(AF_UNIX, SOCK_STREAM, 0));
    require(server.value >= 0, "socket_create_failed");
    require(fcntl(server.value, F_SETFD, FD_CLOEXEC) == 0, "socket_cloexec_failed");
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto path = config.socket.string();
    require(path.size() < sizeof(address.sun_path), "socket_path_too_long");
    std::strncpy(address.sun_path, path.c_str(), sizeof(address.sun_path) - 1);
    unlink(path.c_str());
    require(bind(server.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "socket_bind_failed");
    require(chmod(path.c_str(), 0600) == 0, "socket_mode_failed");
    if (!config.test_mode)
        require(chown(path.c_str(), config.allowed_uid, 0) == 0, "socket_owner_failed");

    require(listen(server.value, 4) == 0, "socket_listen_failed");
    for (;;) {
        const int connection = accept(server.value, nullptr, nullptr);
        if (connection < 0) {
            if (errno == EINTR) continue;
            return; // launchd restarts the daemon on failure.
        }
        Fd accepted(connection);
        timeval timeout{5, 0};
        if (fcntl(connection, F_SETFD, FD_CLOEXEC) != 0 ||
            setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            setsockopt(connection, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
            continue;
        const auto response = answer(config, connection).dump() + "\n";
        std::size_t offset = 0;
        while (offset < response.size()) {
            const auto size = write(connection, response.data() + offset, response.size() - offset);
            if (size < 0 && errno == EINTR) continue;
            if (size <= 0) break;
            offset += static_cast<std::size_t>(size);
        }
    }
}
}

int main(int argc, char** argv) {
    using namespace wgtw::mac_helper;
    signal(SIGPIPE, SIG_IGN);
    try {
        fs::path config_path;
        bool test_mode = false;
        for (int i = 1; i < argc; ++i) {
            const std::string_view arg(argv[i]);
            if (arg == "--config" && i + 1 < argc) config_path = argv[++i];
            else if (arg == "--test-config" && i + 1 < argc) { config_path = argv[++i]; test_mode = true; }
            else return 2;
        }
        if (config_path.empty()) {
            std::cerr << "usage: wgtw_mac_helper --config PATH | --test-config PATH\n";
            return 2;
        }
        if (!test_mode) require(geteuid() == 0, "root_required");
        umask(0077);
        serve(load_config(config_path, test_mode));
        return 0;
    } catch (const SetupError& error) {
        std::cerr << "helper_config_failed: " << error.what() << '\n';
        return 1;
    } catch (const std::exception&) {
        std::cerr << "helper_failed\n";
        return 1;
    }
}
