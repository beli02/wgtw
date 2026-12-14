// Root-side macOS activation core, shared by the one-shot wgtw_mac_admin CLI
// (AppleScript elevation path) and the wgtw_mac_helper launchd daemon (app
// mode). One implementation, two callers: validation is identical, so the
// app-mode helper admits exactly what the per-connection CLI admitted.
// The leased WireGuard helper owns interface cleanup; the lease mechanism
// needs no privileges, so neither entry point implements stopping.
#pragma once
#include <arpa/inet.h>
#include <fcntl.h>
#include <libproc.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <nlohmann/json.hpp>
#include <CommonCrypto/CommonDigest.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace wgtw::mac_admin {
using Json = nlohmann::json;
namespace fs = std::filesystem;
using namespace std::chrono_literals;

struct Fd {
    int value;
    explicit Fd(int fd) : value(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (value >= 0) ::close(value); }
};
struct SetupError : std::runtime_error { using std::runtime_error::runtime_error; };

inline void require(bool ok, const char* reason) {
    if (!ok) throw SetupError(reason);
}
inline struct stat check_file(int fd, uid_t uid) {
    struct stat info {};
    require(fd >= 0 && fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
            info.st_uid == uid && !(info.st_mode & 0077), "protected_file_required");
    return info;
}
inline std::string read_private(const fs::path& path, uid_t uid, std::size_t cap) {
    Fd fd(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    auto info = check_file(fd.value, uid);
    require(info.st_size > 0 && static_cast<std::uintmax_t>(info.st_size) <= cap, "file_bounds");
    std::string data(static_cast<std::size_t>(info.st_size), '\0');
    std::size_t offset = 0;
    while (offset < data.size()) {
        auto size = read(fd.value, data.data() + offset, data.size() - offset);
        if (size < 0 && errno == EINTR) continue;
        require(size > 0, "file_read_failed");
        offset += static_cast<std::size_t>(size);
    }
    char extra;
    require(read(fd.value, &extra, 1) == 0, "file_changed");
    return data;
}
inline std::string digest(const std::string& data) {
    unsigned char bytes[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.data(), static_cast<CC_LONG>(data.size()), bytes);
    std::string result;
    for (auto byte : bytes) {
        constexpr char digits[] = "0123456789abcdef";
        result += digits[byte >> 4];
        result += digits[byte & 15];
    }
    return result;
}
inline void directory(const fs::path& path, uid_t owner, bool create) {
    if (create) require(mkdir(path.c_str(), 0700) == 0 || errno == EEXIST, "directory_create_failed");
    struct stat info {};
    require(lstat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode) &&
            info.st_uid == owner && !(info.st_mode & 0077), "protected_directory_required");
}
inline void put(const fs::path& path, const std::string& data, mode_t mode) {
    auto name = (path.parent_path() / ".wgtw-XXXXXX").string();
    Fd fd(mkstemp(name.data()));
    require(fd.value >= 0, "file_create_failed");
    try {
        require(fchmod(fd.value, mode) == 0, "file_mode_failed");
        std::size_t offset = 0;
        while (offset < data.size()) {
            auto size = write(fd.value, data.data() + offset, data.size() - offset);
            if (size < 0 && errno == EINTR) continue;
            require(size > 0, "file_write_failed");
            offset += static_cast<std::size_t>(size);
        }
        require(fsync(fd.value) == 0 && rename(name.c_str(), path.c_str()) == 0, "file_publish_failed");
    } catch (...) {
        unlink(name.c_str());
        throw;
    }
}
inline std::uint32_t address(const std::string& text) {
    in_addr ip {};
    require(inet_pton(AF_INET, text.c_str(), &ip) == 1, "invalid_peer_address");
    return ntohl(ip.s_addr);
}
inline void check_routes(const std::string& peer) {
    const auto selected = address(peer);
    std::unique_ptr<FILE, decltype(&pclose)> table(popen("/usr/sbin/netstat -rn -f inet", "r"), pclose);
    require(bool(table), "route_inspection_failed");
    std::array<char, 1024> line {};
    while (fgets(line.data(), line.size(), table.get())) {
        std::string text;
        std::istringstream(line.data()) >> text;
        if (text.empty() || text.front() < '0' || text.front() > '9') continue;
        const auto slash = text.find('/');
        auto host = text.substr(0, slash);
        while (std::count(host.begin(), host.end(), '.') < 3) host += ".0";
        in_addr ip {};
        if (inet_pton(AF_INET, host.c_str(), &ip) != 1) continue;
        const auto width = slash == text.npos ? 32 : std::stoi(text.substr(slash + 1));
        if (width <= 1 || width > 32) continue;
        const auto mask = UINT32_MAX << (32 - width);
        require((selected & mask) != (ntohl(ip.s_addr) & mask), "test_peer_route_conflict");
    }
    require(pclose(table.release()) == 0, "route_inspection_failed");
}
inline void stop_child(pid_t pid) {
    kill(pid, SIGTERM);
    const auto end = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < end) {
        if (waitpid(pid, nullptr, WNOHANG) == pid) return;
        std::this_thread::sleep_for(50ms);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
}

// Validation-only stage: everything the CLI checked before touching
// root-owned state, including the exclusive setup lock (held for the
// lifetime of the returned guard fd) so a concurrent activation loses.
struct ValidatedActivation {
    Json manifest;
    fs::path stage;
    fs::path lease;
    fs::path status;
    std::string key;
    Json profile;
    uid_t uid = 0;
    std::shared_ptr<Fd> lock;        // held until the activation finishes
    std::shared_ptr<Fd> status_fd;   // leased helper writes its status here
};

inline ValidatedActivation validate_activation(const fs::path& path, const std::string& expected,
                                               const fs::path& base, bool hold_lock = true,
                                               uid_t base_owner = 0) {
    struct stat owner {};
    require(lstat(path.c_str(), &owner) == 0 && owner.st_uid != 0, "desktop_owner_required");
    const auto uid = owner.st_uid;
    const auto staging_root = fs::path("/private/tmp") / ("wgtw-" + std::to_string(uid));
    const auto stage = path.parent_path();
    require(path.filename() == "install.json" && stage.parent_path() == staging_root &&
            std::regex_match(stage.filename().string(), std::regex("launch-[A-Za-z0-9]{6}")),
            "unexpected_manifest_path");
    directory(staging_root, uid, false);
    directory(stage, uid, false);
    const auto raw = read_private(path, uid, 16384);
    require(digest(raw) == expected, "staged_manifest_changed");
    auto manifest = Json::parse(raw);
    require(manifest.at("uid") == uid, "desktop_owner_mismatch");
    const auto lease = stage/"lease.json", status = stage/"status.json";
    require(manifest.at("lease") == lease.string() && manifest.at("status") == status.string(), "unexpected_lease_paths");
    read_private(lease, uid, 512);
    auto status_fd = std::make_shared<Fd>(open(status.c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    check_file(status_fd->value, uid);
    const auto key_path = stage/"client.key";
    require(manifest.at("key_source") == key_path.string(), "unexpected_staged_key_path");
    const auto key = read_private(key_path, uid, 256);
    require(digest(key) == manifest.at("key_sha256").get<std::string>(), "staged_key_changed");
    auto profile = manifest.at("profile");
    check_routes(profile.at("peer_ip").get<std::string>());

    ValidatedActivation result;
    result.manifest = manifest;
    result.stage = stage;
    result.lease = lease;
    result.status = status;
    result.key = key;
    result.profile = profile;
    result.uid = uid;
    result.status_fd = status_fd;
    if (hold_lock) {
        // Production holds these root-owned; unprivileged test mode passes
        // its own uid so the identical checks run against a test base.
        directory(base, base_owner, false);
        for (const auto* name : {"bin", "run", "keys"}) directory(base/name, base_owner, true);
        Fd lock(open((base/"run/admin.lock").c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600));
        check_file(lock.value, base_owner);
        require(flock(lock.value, LOCK_EX | LOCK_NB) == 0, "Mac_setup_already_running");
        // The descriptor stays open through the shared_ptr; releasing it
        // would drop the exclusive setup lock mid-activation.
        result.lock = std::shared_ptr<Fd>(new Fd(lock.value), [](Fd* held) { delete held; });
        lock.value = -1;
    }
    return result;
}

// Privileged stage: installs the key/profile and forks the root-owned
// WireGuard helper. Runs only as root in production.
inline Json perform_activation(const ValidatedActivation& validated, const fs::path& base) {
    const auto& manifest = validated.manifest;
    const auto executable = base/"bin/wgtw-wireguard";
    const auto state = base/"run/state.json";
    if (fs::exists(state)) {
        auto old = Json::parse(read_private(state, 0, 4096));
        std::array<char, PROC_PIDPATHINFO_MAXSIZE> process {};
        const auto pid = old.at("pid").get<int>();
        require(pid > 0 && (proc_pidpath(pid, process.data(), process.size()) <= 0 ||
                           process.data() != executable.string()), "prior_interface_still_running");
    }
    Fd executable_fd(open(executable.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    require((check_file(executable_fd.value, 0).st_mode & S_IXUSR) != 0, "root_wireguard_helper_required");
    put(base/"keys/client.key", validated.key, 0600);
    auto profile = validated.profile;
    profile["private_key_file"] = (base/"keys/client.key").string();
    put(base/"wireguard.json", profile.dump(), 0600);
    Fd log(open((base/"run/interface.log").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600));
    require(log.value >= 0, "interface_log_failed");
    int pair[2];
    require(pipe(pair) == 0, "readiness_pipe_failed");
    Fd ready(pair[0]), child_ready(pair[1]);
    std::vector<std::string> args{executable.string(), "-mode", "tun", "-config", (base/"wireguard.json").string(),
        "-lease", validated.lease.string(), "-lease-owner", std::to_string(validated.uid), "-ready-fd", std::to_string(child_ready.value),
        "-status-fd", std::to_string(validated.status_fd->value)};
    std::vector<char*> argv;
    for (auto& arg : args) argv.push_back(arg.data());
    argv.push_back(nullptr);
    auto pid = fork();
    require(pid >= 0, "interface_fork_failed");
    if (pid == 0) {
        close(ready.value);
        int null = open("/dev/null", O_RDONLY);
        const int status_fd = validated.status_fd->value;
        if (setsid() < 0 || null < 0 || dup2(null, STDIN_FILENO) < 0 ||
            dup2(log.value, STDOUT_FILENO) < 0 || dup2(log.value, STDERR_FILENO) < 0 ||
            fcntl(status_fd, F_SETFD, 0) < 0) _exit(126);
        close(null);
        char path_env[] = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";
        char tun_env[] = "WG_TUN_NAME_FILE=";
        char* env[] = {path_env, tun_env, nullptr};
        execve(executable.c_str(), argv.data(), env);
        _exit(126);
    }
    close(child_ready.value); child_ready.value = -1;
    try {
        std::string message;
        auto end = std::chrono::steady_clock::now() + 15s;
        while (std::chrono::steady_clock::now() < end && message.find('\n') == message.npos) {
            pollfd wait{ready.value, POLLIN, 0};
            if (poll(&wait, 1, 200) <= 0) continue;
            std::array<char, 512> chunk{};
            auto count = read(ready.value, chunk.data(), chunk.size());
            if (count <= 0) break;
            message.append(chunk.data(), static_cast<std::size_t>(count));
            require(message.size() <= 4096, "readiness_bounds");
        }
        auto value = Json::parse(message);
        require(value.at("pid") == pid && std::regex_match(value.at("interface").get<std::string>(), std::regex("utun[0-9]+")),
                "owned_interface_readiness_failed");
        put(state, value.dump(), 0600);
        return value;
    } catch (...) {
        stop_child(pid);
        throw;
    }
}
}
