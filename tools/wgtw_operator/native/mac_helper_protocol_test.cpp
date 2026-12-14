// Local verification for the helper protocol layer: request validation, the
// operator client against the real helper daemon in test mode (authorized
// start, duplicate concurrent activation, unauthorized caller, invalid
// inputs, status query), and the fake helper's error/timeout/garbage modes
// that drive the operator-side failure handling.
#include <arpa/inet.h>
#include <fcntl.h>
#include "mac_admin_core.hpp"
#include "mac_helper_client.hpp"
#include "mac_helper_protocol.hpp"

#include <atomic>
#include <csignal>
#include <atomic>
#include <cstdlib>
#include <thread>
#include <fcntl.h>
#include <sys/file.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace wgtw::mac_helper;

namespace {

int failures = 0;

void expect(bool condition, const std::string& label) {
    if (!condition) {
        std::cout << "FAIL: " << label << '\n';
        ++failures;
    }
}

const char* helper_binary() {
    const auto* path = std::getenv("WGTW_HELPER_BINARY");
    return path && *path ? path : "./wgtw_mac_helper";
}
const char* fake_binary() {
    const auto* path = std::getenv("WGTW_FAKE_HELPER_BINARY");
    return path && *path ? path : "./wgtw_fake_helper";
}

struct Server {
    pid_t pid = -1;
    fs::path socket;
    ~Server() {
        if (pid > 0) {
            kill(pid, SIGTERM);
            int status = 0;
            waitpid(pid, &status, 0);
        }
    }
};

// Starts a helper subprocess with the given argument list and waits for its
// socket to accept connects.
Server start_helper(const std::string& binary, const fs::path& socket,
                    const std::vector<std::string>& args) {
    Server server;
    server.socket = socket;
    server.pid = fork();
    if (server.pid == 0) {
        const auto err = socket.string() + ".stderr";
        const int redirect = open(err.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (redirect >= 0) dup2(redirect, STDERR_FILENO);
        std::vector<std::string> full{binary};
        full.insert(full.end(), args.begin(), args.end());
        std::vector<char*> argv;
        for (auto& arg : full) argv.push_back(arg.data());
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        if (fs::exists(socket)) return server;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    std::cout << "FAIL: helper socket never appeared\n";
    exit(1);
}

fs::path write_file(const fs::path& dir, const std::string& name, const std::string& content,
                    mode_t mode = 0600) {
    const auto path = dir / name;
    std::ofstream out(path);
    out << content;
    out.close();
    ::chmod(path.c_str(), mode);
    return path;
}

// Builds a staging directory the way the operator does, owned by this uid.
struct Staging {
    fs::path root;
    fs::path manifest;
    std::string digest;
};

// Finds an IPv4 address not covered by any route wider than /1.
std::string free_peer_address() {
    std::unique_ptr<FILE, decltype(&pclose)> table(popen("/usr/sbin/netstat -rn -f inet", "r"), pclose);
    std::vector<std::pair<std::uint32_t, int>> routes;
    std::array<char, 1024> line {};
    while (table && fgets(line.data(), line.size(), table.get())) {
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
        routes.emplace_back(ntohl(ip.s_addr), width);
    }
    for (unsigned first = 1; first < 255; ++first) {
        if (first == 10 || first == 127 || first >= 224) continue;
        for (unsigned second = 200; second < 255; ++second) {
            const std::uint32_t address_bits = (first << 24) | (second << 8) | 7u;
            bool covered = false;
            for (const auto& [network, width] : routes) {
                const auto mask = width >= 32 ? ~0u : UINT32_MAX << (32 - width);
                if ((address_bits & mask) == (network & mask)) { covered = true; break; }
            }
            if (!covered) {
                char text[16];
                snprintf(text, sizeof(text), "%u.%u.200.7", first, second);
                return text;
            }
        }
    }
    return {}; // The current routing table leaves no test address free.
}

Staging stage_valid(const fs::path& tmp, const std::string& peer) {
    using namespace wgtw::mac_admin;
    Staging staging;
    // The validator pins the staging layout to the real operator's
    // per-uid location under /private/tmp.
    staging.root = fs::path("/private/tmp") / ("wgtw-" + std::to_string(geteuid()));
    fs::create_directories(staging.root);
    // The operator stages under a 0700 directory; the validator enforces it.
    fs::permissions(staging.root, fs::perms::owner_all);
    std::string pattern = (staging.root / "launch-XXXXXX").string();
    std::vector<char> buffer(pattern.begin(), pattern.end());
    buffer.push_back('\0');
    require(mkdtemp(buffer.data()) != nullptr, "mkdtemp");
    staging.root = staging.root / fs::path(buffer.data()).filename();
    const auto key = write_file(staging.root, "client.key", "synthetic-key", 0600);
    const auto lease = write_file(staging.root, "lease.json",
                                  R"({"sequence":0,"stop":false})", 0600);
    write_file(staging.root, "status.json", "{}", 0600);
    // Peer candidates the local routing table is unlikely to cover; the
    // helper's route-conflict check rejects overlaps the same way the CLI
    // always has.
    const Json profile{{"peer_ip", peer}, {"endpoint_port", 42440}, {"listen_port", 42441}};
    const auto key_data = read_private(key, geteuid(), 256);
    const auto manifest = Json{{"uid", geteuid()}, {"profile", profile},
        {"key_source", key.string()}, {"key_sha256", digest(key_data)},
        {"lease", lease.string()}, {"status", (staging.root / "status.json").string()}}.dump();
    staging.manifest = write_file(staging.root, "install.json", manifest, 0600);
    staging.digest = digest(manifest);
    return staging;
}

}

int main() {
    auto tmp = fs::temp_directory_path() / ("wgtw-helper-test-" + std::to_string(geteuid()));
    fs::remove_all(tmp);
    fs::create_directories(tmp);
    const auto base = tmp / "base";
    // The installer creates the base before the daemon ever runs; mirror it,
    // including the 0700 mode the activation validation enforces.
    fs::create_directories(base);
    fs::permissions(base, fs::perms::owner_all);
    const auto socket = tmp / "helper.sock";
    const auto uid = static_cast<unsigned>(geteuid());
    const auto config = write_file(tmp, "helper.json",
        Json{{"allowed_uid", uid}, {"base", base}, {"socket", socket}}.dump(), 0600);

    // Request validation.
    expect(valid_request_line("status"), "status verb accepted");
    expect(valid_request_line("activate /private/tmp/x 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), "activate accepted");
    expect(!valid_request_line(""), "empty rejected");
    expect(!valid_request_line("activate /x"), "digest-less activate rejected");
    expect(!valid_request_line("activate /x ZZ"), "short digest rejected");
    expect(!valid_request_line("activate /x 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg"), "non-hex digest rejected");
    expect(!valid_request_line("activate /x 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef extra"), "extra field rejected");
    expect(!valid_request_line("format-c /x"), "arbitrary verb rejected");
    expect(!valid_request_line(std::string(kLineLimit + 1, 'a')), "oversized request rejected");

    // Real helper in test mode: the full validation path without privilege.
    {
        Server server = start_helper(helper_binary(), socket, {"--test-config", config});
        const auto peer = free_peer_address();
        if (peer.empty()) {
            std::cout << "note: no route-free test peer under the current table; skipping route-bound cases\n";
            fs::remove_all(tmp);
            return failures == 0 ? 0 : 1;
        }
        auto staging = stage_valid(tmp, peer);
        // Authorized start.
        ActivationResponse ok;
        bool transport_ok = true;
        try {
            ok = activate(socket, staging.manifest, staging.digest);
        } catch (const std::exception& error) {
            transport_ok = false;
            std::cout << "note: transport failure: " << error.what() << '\n';
            const auto err = socket.string() + ".stderr";
            std::ifstream helper_err(err);
            std::string line;
            while (std::getline(helper_err, line)) std::cout << "helper stderr: " << line << '\n';
        }
        expect(transport_ok && ok.ok, "authorized activate succeeds");
        if (transport_ok) {
            expect(ok.payload.value("test_mode", false) && ok.payload.value("validated_uid", 0) == uid,
                   "test-mode activation reports validated identity");
        }
        // Status query.
        const auto status = activate(socket, "status");
        expect(status.ok && status.payload.contains("state"), "status query answers");
        // Invalid digest: the helper reports the rejection as an error
        // response, not a transport failure.
        const auto bad_digest = activate(socket, staging.manifest, std::string(64, '0'));
        expect(!bad_digest.ok, "digest mismatch rejected");
        expect(bad_digest.payload.value("reason", "").find("staged_manifest_changed") == 0,
               "digest mismatch carries the validation reason");
        // Invalid inputs at the protocol layer.
        bool locally_rejected = false;
        try { activate(socket, "format-c /x"); }
        catch (const std::exception&) { locally_rejected = true; }
        expect(locally_rejected, "arbitrary command rejected locally");
        // Invalid manifest path (outside the per-uid staging pattern).
        const auto rogue = write_file(tmp, "install.json", "{}", 0600);
        const auto rogue_response = activate(socket, rogue, std::string(64, 'a'));
        expect(!rogue_response.ok &&
                   rogue_response.payload.value("reason", "") == "unexpected_manifest_path",
               "rogue manifest path rejected");
        // Duplicate activation: an externally held exclusive setup lock
        // (exactly what a concurrent activation holds) must reject the
        // second request deterministically.
        bool duplicate_rejected = false;
        {
            using namespace wgtw::mac_admin;
            fs::create_directories(base / "run");
            Fd lock(open((base / "run/admin.lock").c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600));
            require(flock(lock.value, LOCK_EX | LOCK_NB) == 0, "test lock");
            const auto response = activate(socket, staging.manifest, staging.digest);
            duplicate_rejected = !response.ok &&
                response.payload.value("reason", "").find("Mac_setup_already_running") != std::string::npos;
        }
        expect(duplicate_rejected, "duplicate activation rejected while the setup lock is held");
    }

    // Unauthorized caller: the fake helper rejects a mismatched peer uid.
    {
        const auto fake_socket = tmp / "fake.sock";
        const auto fake_log = tmp / "fake.log";
        Server server = start_helper(fake_binary(), fake_socket,
                                     {"--socket", fake_socket, "--mode", "success",
                                      "--peer-uid", std::to_string(uid + 1234), "--log", fake_log});
        bool rejected = false;
        try {
            const auto response = activate(fake_socket, "activate /private/tmp/wgtw-x/launch-abc123/install.json " + std::string(64, 'a'));
            rejected = !response.ok && response.payload.value("error", "") == "unauthorized_caller";
        } catch (const std::exception&) { rejected = true; }
        expect(rejected, "unauthorized caller rejected");
    }

    // Fake helper error/timeout/garbage modes: the operator client's failure
    // handling (failed start cleanup uses the same throw path).
    {
        const auto fake_socket = tmp / "fake-error.sock";
        Server server = start_helper(fake_binary(), fake_socket,
                                     {"--socket", fake_socket, "--mode", "error", "--log", tmp / "fake2.log"});
        const auto response = activate(fake_socket, "activate /x " + std::string(64, 'a'));
        expect(!response.ok && response.payload.value("reason", "") == "fake_error",
               "helper-reported error surfaces with reason");
    }
    {
        const auto fake_socket = tmp / "fake-timeout.sock";
        Server server = start_helper(fake_binary(), fake_socket,
                                     {"--socket", fake_socket, "--mode", "timeout", "--delay-ms", "3000",
                                      "--log", tmp / "fake3.log"});
        bool timed_out = false;
        try {
            auto short_timeout = std::chrono::seconds(1);
            activate(fake_socket, "status", short_timeout);
        } catch (const std::exception& error) {
            timed_out = std::string(error.what()).find("timeout") != std::string::npos ||
                        std::string(error.what()).find("unavailable") != std::string::npos;
        }
        expect(timed_out, "unresponsive helper times out");
    }
    {
        const auto fake_socket = tmp / "fake-garbage.sock";
        Server server = start_helper(fake_binary(), fake_socket,
                                     {"--socket", fake_socket, "--mode", "garbage", "--log", tmp / "fake4.log"});
        bool invalid = false;
        try { activate(fake_socket, "status"); }
        catch (const std::exception& error) {
            invalid = std::string(error.what()).find("invalid_json") != std::string::npos;
        }
        expect(invalid, "garbage response rejected as invalid");
    }

    fs::remove_all(tmp);
    if (failures == 0) {
        std::cout << "ok: helper protocol, auth, duplicate lock, invalid inputs, failure modes\n";
        return 0;
    }
    std::cout << failures << " failures\n";
    return 1;
}
