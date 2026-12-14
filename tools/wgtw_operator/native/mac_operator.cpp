#include "failure_diagnostics.hpp"
#include "mac_helper_client.hpp"
#include "os_probe_policy.hpp"
// Unprivileged owner of one Mac WGTW session. WireGuard and the Mac
// administrator helper retain their own authentication and privilege boundaries.
#include "../../wgtw_runtime/protected_file.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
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
#include <charconv>
#include <chrono>
#include <cctype>
#include <cerrno>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {
namespace fs = std::filesystem;
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr int experimental_30_lanes = 30;
constexpr int experimental_40_lanes = 40;
constexpr int experimental_60_lanes = 60;
const fs::path admin_binary = "/Library/Application Support/WGTW/bin/wgtw_mac_admin";
volatile sig_atomic_t stopped = 0;

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

void require(bool condition, const char* message) {
    if (!condition) throw Error(message);
}

struct Fd {
    int value = -1;
    explicit Fd(int fd = -1) : value(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : value(std::exchange(other.value, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            reset();
            value = std::exchange(other.value, -1);
        }
        return *this;
    }
    ~Fd() { reset(); }
    void reset() {
        if (value >= 0) close(std::exchange(value, -1));
    }
};

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    return first == value.npos ? "" : value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}

std::optional<std::uint64_t> status_counter(std::string_view line, std::string_view key) {
    const std::string prefix = std::string(key) + "=";
    std::istringstream fields{std::string(line)};
    for (std::string field; fields >> field;) {
        if (!field.starts_with(prefix))
            continue;
        std::uint64_t value = 0;
        const auto text = std::string_view(field).substr(prefix.size());
        const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
        if (result.ec == std::errc{} && result.ptr == text.data() + text.size())
            return value;
        return std::nullopt;
    }
    return std::nullopt;
}

int number(std::string_view text, int min, int max) {
    int value = 0;
    const auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), value);
    require(err == std::errc() && end == text.data() + text.size() && value >= min && value <= max,
            "invalid numeric option or protocol value");
    return value;
}

std::string ipv4(const std::string& value) {
    in_addr addr {};
    require(inet_pton(AF_INET, value.c_str(), &addr) == 1, "invalid IPv4 address");
    const auto first = ntohl(addr.s_addr) >> 24;
    require(first > 0 && first < 224, "invalid IPv4 address");
    return value;
}

std::string protected_file(const fs::path& path, std::size_t cap) {
    auto result = wgtw::runtime::read_private_file(path.string(), cap);
    require(result.error == wgtw::runtime::FileError::none, "protected operator file unavailable");
    return std::move(result.data);
}

Json parse_json(const std::string& text) {
    auto result = Json::parse(text, nullptr, false);
    require(result.is_object(), "invalid control response");
    return result;
}

std::string digest(const std::string& data) {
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

void write_all(int fd, std::string_view value) {
    while (!value.empty()) {
        const auto size = write(fd, value.data(), value.size());
        if (size < 0 && errno == EINTR) continue;
        require(size > 0, "operator write failed");
        value.remove_prefix(static_cast<std::size_t>(size));
    }
}

void atomic_write(const fs::path& path, std::string_view data) {
    auto tmp = (path.parent_path() / ".wgtw-XXXXXX").string();
    Fd fd(mkstemp(tmp.data()));
    require(fd.value >= 0, "operator temporary file failed");
    try {
        write_all(fd.value, data);
        require(fsync(fd.value) == 0 && rename(tmp.c_str(), path.c_str()) == 0, "operator file commit failed");
    } catch (...) {
        unlink(tmp.c_str());
        throw;
    }
}

void private_directory(const fs::path& path, bool create) {
    if (create) require(mkdir(path.c_str(), 0700) == 0 || errno == EEXIST, "operator directory creation failed");
    struct stat info {};
    require(lstat(path.c_str(), &info) == 0 && S_ISDIR(info.st_mode) && info.st_uid == geteuid() &&
            !(info.st_mode & 0077), "protected operator directory required");
}

std::string quote(std::string_view value) {
    std::string out = "'";
    for (const char c : value) {
        if (c == '\'') out += "'\\''";
        else out += c;
    }
    return out + "'";
}

fs::path executable() {
    std::uint32_t length = 0;
    _NSGetExecutablePath(nullptr, &length);
    std::vector<char> path(length);
    require(_NSGetExecutablePath(path.data(), &length) == 0, "could not locate operator binary");
    return fs::canonical(path.data());
}

using Args = std::vector<std::string>;
using Environment = std::map<std::string, std::string>;

class Child {
public:
    Child(const Args& args, const fs::path& cwd, bool merge_error = false, const Environment& env = {}) {
        int in[2], out[2];
        require(pipe(in) == 0, "control pipe failed");
        Fd child_in(in[0]), parent_in(in[1]);
        require(pipe(out) == 0, "status pipe failed");
        Fd parent_out(out[0]), child_out(out[1]);
        for (const auto fd : {in[0], in[1], out[0], out[1]})
            require(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, "pipe setup failed");
        require(fcntl(out[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(in[1], F_SETFL, O_NONBLOCK) == 0,
                "nonblocking pipe setup failed");
        std::vector<char*> argv;
        for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);
        pid_ = fork();
        require(pid_ >= 0, "process start failed");
        if (pid_ == 0) {
            setpgid(0, 0);
            signal(SIGPIPE, SIG_DFL);
            signal(SIGTERM, SIG_DFL);
            signal(SIGINT, SIG_DFL);
            signal(SIGHUP, SIG_DFL);
            int error = merge_error ? out[1] : open("/dev/null", O_WRONLY);
            if (error < 0 || chdir(cwd.c_str()) || dup2(in[0], STDIN_FILENO) < 0 ||
                dup2(out[1], STDOUT_FILENO) < 0 || dup2(error, STDERR_FILENO) < 0) _exit(126);
            if (!merge_error && error > STDERR_FILENO) close(error);
            for (const auto& [key, value] : env)
                if (setenv(key.c_str(), value.c_str(), 1) != 0) _exit(126);
            execv(argv[0], argv.data());
            _exit(127);
        }
        setpgid(pid_, pid_);
        input_ = std::move(parent_in);
        output_ = std::move(parent_out);
    }

    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
    ~Child() {
        input_.reset();
        if (!code_) {
            signal_child(SIGKILL);
            const auto deadline = Clock::now() + 250ms;
            int status;
            do {
                const auto result = waitpid(pid_, &status, WNOHANG);
                if (result == pid_ || (result < 0 && errno != EINTR)) break;
                std::this_thread::sleep_for(10ms);
            } while (Clock::now() < deadline);
        }
    }
    int output() const { return output_.value; }
    int termination_signal() const { return termination_signal_; }
    void close_input() { input_.reset(); }

    void send(const std::string& line) {
        require(line.size() < 128 && line.find('\n') == std::string::npos, "invalid child command");
        write_all(input_.value, line + "\n");
    }

    void signal_child(int signo) const {
        if (!code_ && kill(-pid_, signo) < 0 && errno == ESRCH) kill(pid_, signo);
    }

    std::optional<int> code() {
        if (code_) return code_;
        int status = 0;
        const auto result = waitpid(pid_, &status, WNOHANG);
        if (result == pid_) {
            const auto ended=wgtw::diagnostics::Exit::decode(status);
            termination_signal_=ended.signal;
            code_=ended.signal?128+ended.signal:ended.code;
        }
        else if (result < 0 && errno != EINTR) throw Error("child wait failed");
        return code_;
    }

    template<class Callback>
    void read_output(Callback consume) {
        if (output_.value < 0) return;
        std::array<char, 4096> chunk;
        for (int i = 0; i < 16; ++i) {
            const auto size = read(output_.value, chunk.data(), chunk.size());
            if (size > 0) consume(std::string_view(chunk.data(), static_cast<std::size_t>(size)));
            else if (!size) {
                output_.reset();
                break;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            else if (errno != EINTR) throw Error("child output failed");
        }
    }

private:
    pid_t pid_ = -1;
    Fd input_, output_;
    std::optional<int> code_;
    int termination_signal_=0;
};

struct Result {
    int code;
    std::string output;
};

Result command(const Args& args, const fs::path& cwd, std::chrono::seconds timeout, std::size_t cap = 65536,
               const Environment& env = {}, bool allow_stopped = false) {
    Child child(args, cwd, false, env);
    child.close_input();
    std::string output;
    const auto deadline = Clock::now() + timeout;
    auto read = [&] {
        child.read_output([&](std::string_view chunk) {
            require(chunk.size() <= cap - output.size(), "bounded command output exceeded");
            output += chunk;
        });
    };
    while (Clock::now() < deadline && (allow_stopped || !stopped)) {
        read();
        if (const auto code = child.code()) {
            read();
            return {*code, std::move(output)};
        }
        pollfd poller{child.output(), POLLIN, 0};
        poll(&poller, 1, 100);
    }
    if (stopped && !allow_stopped) throw Error("operator command interrupted");
    throw Error("operator command timed out after " + std::to_string(timeout.count()) +
                "s (received " + std::to_string(output.size()) + " bytes)");
}

std::string checked_command(const Args& args, const fs::path& cwd, std::chrono::seconds timeout,
                            std::size_t cap = 65536) {
    auto result = command(args, cwd, timeout, cap);
    require(result.code == 0, "operator command failed");
    return std::move(result.output);
}

bool route_matches(const std::string& route, const std::string& interface) {
    std::istringstream lines(route);
    std::string line;
    while (std::getline(lines, line)) {
        line = trim(line);
        if (line.starts_with("interface:")) return trim(line.substr(10)) == interface;
    }
    return false;
}

void require_direct(const fs::path& cwd) {
    const auto state = checked_command({"/usr/sbin/scutil", "--nc", "list"}, cwd, 3s);
    const auto route = checked_command({"/sbin/route", "-n", "get", "default"}, cwd, 3s);
    require(state.find("(Connected)") == std::string::npos && std::regex_search(route, std::regex("(^|\n)[ \t]*interface:[ \t]*en[0-9]+[ \t]*(\n|$)")),
            "disconnect Happ and other VPNs before IPv4 internet mode");
}

constexpr std::array<std::string_view, 8> os_probe_stages{"setup", "peer_route", "peer_ping", "peer_transfer", "public_dns", "public_route", "public_request", "public_address"};

void probe_os(const fs::path& directory, const std::string& interface, const std::string& expected_exit, std::string_view& stage) {
    require(std::regex_match(interface, std::regex("utun[0-9]+")), "invalid tunnel interface");
    const auto profile = parse_json(protected_file(directory / "client/wireguard.json", 8192));
    const auto peer = ipv4(profile.at("peer_ip").get<std::string>());
    const auto port = number(profile.at("probe_port").dump(), 1024, 65535);
    auto route = [&](const std::string& host) {
        return route_matches(checked_command({"/sbin/route", "-n", "get", host}, directory, 3s), interface);
    };
    stage = "peer_route";
    require(route(peer), "owned tunnel route required");
    stage = "peer_ping";
    const auto ping = checked_command({"/sbin/ping", "-n", "-c", "3", "-W", "3000", peer}, directory, 15s);
    require(ping.find("3 packets transmitted, 3 packets received, 0.0% packet loss") != std::string::npos, "tunnel ping failed");
    std::cout << "wireguard_os_ping_pass packets=3\n" << std::flush;
    stage = "peer_transfer";
    const auto data = checked_command({"/usr/bin/curl", "-q", "-4", "--noproxy", "*", "--max-time", "20",
        "--max-filesize", "65536", "--fail", "--silent", "http://" + peer + ":" + std::to_string(port) + "/blob"},
        directory, 22s, 65536);
    std::string expected(65536, '\0');
    for (std::size_t i = 0; i < expected.size(); ++i) expected[i] = static_cast<char>((i * 17 + 11) & 255);
    require(data == expected, "tunnel transfer did not match");
    std::cout << "wireguard_os_file_pass bytes=65536 sha256=" << digest(data) << '\n' << std::flush;
    if (expected_exit.empty()) return;
    stage = "public_dns";
    const auto addresses = checked_command({"/usr/bin/dscacheutil", "-q", "host", "-a", "name", "api.ipify.org"},
                                            directory, 5s, 8192);
    std::smatch match;
    require(std::regex_search(addresses, match, std::regex("(?:^|\n)ip_address: ([0-9.]+)")), "public probe DNS failed");
    const auto target = ipv4(match[1].str());
    stage = "public_route";
    require(route(target), "public probe route does not use owned tunnel");
    stage = "public_request";
    const auto value = checked_command({"/usr/bin/curl", "-q", "-4", "--noproxy", "*", "--max-time", "20",
        "--max-filesize", "64", "--fail", "--silent", "--resolve", "api.ipify.org:443:" + target,
        "https://api.ipify.org/"}, directory, 22s, 64);
    stage = "public_address";
    require(ipv4(trim(value)) == expected_exit, "public IP does not match VPS");
    std::cout << "Public IPv4 exit verified: VPS IP matches.\n" << std::flush;
}

struct Options {
    fs::path directory;
    int lanes = 1;
    int duration = -1;
    bool internet = false;
    bool check = false;
    bool fresh_credentials = false;
    bool paced_uplink = false;
    bool integrated_client = false;
    bool no_periodic_os_probes = false;
    bool use_helper = false;
    std::vector<std::string> direct_ipv4;
    std::optional<std::filesystem::path> helper_socket;
    int metrics_interval = 30;
};

Options options(int argc, char** argv) {
    Options value;
    bool lane_profile = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--operator-dir" && i + 1 < argc) value.directory = argv[++i];
        else if (arg == "--duration" && i + 1 < argc) value.duration = number(argv[++i], 0, 86400);
        else if (arg == "--metrics-interval" && i + 1 < argc) value.metrics_interval = number(argv[++i], 1, 30);
        else if (arg == "--paced-uplink") value.paced_uplink = true;
        else if (arg == "--check") value.check = true;
        else if (arg == "--internet-ipv4") value.internet = true;
        else if (arg == "--direct-ipv4" && i + 1 < argc) {
            require(value.direct_ipv4.size() < 16, "at most 16 direct IPv4 destinations");
            const std::string destination = argv[++i];
            const auto slash = destination.find('/');
            const auto address = ipv4(destination.substr(0, slash));
            if (slash != std::string::npos) (void)number(destination.substr(slash + 1), 1, 32);
            value.direct_ipv4.push_back(slash == std::string::npos ? address : destination);
        }
        else if (arg == "--fresh-credentials") value.fresh_credentials = true;
        else if (arg == "--integrated-client") value.integrated_client = true;
        else if (arg == "--no-periodic-os-probes") value.no_periodic_os_probes = true;
        else if (arg.rfind("--use-helper", 0) == 0) {
            value.use_helper = true;
            if (arg.size() > 12 && arg[12] == '=') {
                const std::string_view path = arg.substr(13);
                require(!path.empty() && path.front() == '/', "--use-helper path must be absolute");
                value.helper_socket = std::filesystem::path(path);
            }
        }
        else if (arg == "--parallel" || arg == "--pool" || arg == "--experimental-30" || arg == "--experimental-40" ||
                 arg == "--experimental-60") {
            require(!lane_profile, "select only one lane profile");
            lane_profile = true;
            if (arg == "--parallel") value.lanes = 2;
            else if (arg == "--experimental-30") value.lanes = experimental_30_lanes;
            else if (arg == "--experimental-40") value.lanes = experimental_40_lanes;
            else if (arg == "--experimental-60") value.lanes = experimental_60_lanes;
            else value.lanes = i + 1 < argc && !std::string_view(argv[i + 1]).starts_with("--")
                ? number(argv[++i], 3, experimental_30_lanes - 1) : 4;
        } else throw Error("invalid command line");
    }
    require(!value.directory.empty(), "--operator-dir is required");
    require(value.direct_ipv4.empty() || value.internet, "direct IPv4 destinations require internet mode");
    require(!value.check || !value.internet, "internet mode requires the Mac interface");
    require(value.lanes == 1 || value.internet || value.check, "lane profiles require --internet-ipv4");
    require(!value.paced_uplink || (value.lanes > 1 && value.internet && !value.check), "paced uplink requires an internet lane profile");
    require(!value.no_periodic_os_probes || (value.internet && !value.check),
            "disabling periodic OS probes requires internet mode");
    if (value.duration < 0) value.duration = value.check ? 660 : 0;
    value.directory = fs::canonical(value.directory);
    return value;
}

int local_port(int i) { return i < 2 ? 39203 + i : 39300 + i; }
std::string lane_name(int i) { return i ? "client" + std::to_string(i + 1) : "client"; }

// Shared-runtime record contract: "lane_<EVENT> index=<INDEX>[ <detail>]".
// Reconstructs the per-process runtime record for one lane.
std::optional<std::pair<int, std::string>> shared_lane_record(std::string_view line, int lanes) {
    constexpr std::string_view prefix = "lane_";
    if (!line.starts_with(prefix))
        return std::nullopt;
    const auto split = line.find(' ');
    const auto event = line.substr(prefix.size(), split == line.npos ? line.npos : split - prefix.size());
    if (event.empty() || event.size() > 32)
        return std::nullopt;
    auto fields = line.substr(split == line.npos ? line.size() : split + 1);
    if (!fields.starts_with("index="))
        return std::nullopt;
    fields.remove_prefix(6);
    const auto split_index = fields.find(' ');
    const auto index_text = fields.substr(0, split_index);
    int index = 0;
    const auto [end, error] = std::from_chars(index_text.data(), index_text.data() + index_text.size(), index);
    if (error != std::errc{} || end != index_text.data() + index_text.size() || index < 0 || index >= lanes)
        return std::nullopt;
    std::string detail{event};
    if (split_index != fields.npos)
        detail += ' ' + std::string(fields.substr(split_index + 1));
    return std::make_pair(index, std::move(detail));
}

struct Process {
    std::unique_ptr<Child> child;
    std::string partial;
};

struct Lane {
    fs::path config;
    std::optional<std::pair<std::string, int>> allocation;
    std::string control;
    std::string status;
    Clock::time_point status_sample{};
    Clock::time_point stop_deadline{};
    bool ready = false;
    bool disabled = false;
    bool drained = false;
    bool joined = false;
    unsigned repair_attempts = 0;
    Clock::time_point next_repair{};
    std::uint64_t last_probe_misses = 0;
    std::uint64_t last_probe_replies = 0;
    unsigned consecutive_probe_loss = 0;
    bool health_sampled = false;
};

class Operator {
    friend void process_fixture();
#ifdef WGTW_SHARED_RECORD_FIXTURE
    friend void shared_record_fixture(const fs::path&);
#endif
public:
    explicit Operator(Options opts)
        : opts_(std::move(opts)), client_(opts_.directory / "client"),
          lock_(open((opts_.directory / "client.lock").c_str(),
                     O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600)),
          lanes_(static_cast<std::size_t>(opts_.lanes)) {
        struct stat info {};
        require(lock_.value >= 0 && fstat(lock_.value, &info) == 0 && S_ISREG(info.st_mode) &&
                info.st_uid == geteuid() && !(info.st_mode & 0077), "invalid operator lock");
        require(flock(lock_.value, LOCK_EX | LOCK_NB) == 0, "another WGTW client is already running");
        log_ = Fd(open((opts_.directory / "session.log").c_str(),
                       O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600));
        require(log_.value >= 0 && fstat(log_.value, &info) == 0 && S_ISREG(info.st_mode) &&
                info.st_uid == geteuid() && !(info.st_mode & 0077) && ftruncate(log_.value, 0) == 0,
                "protected operator log unavailable");
    }

    ~Operator() {
        for (const auto& [_, process] : processes_) process.child->signal_child(SIGKILL);
        processes_.clear();
        for (const auto& path : {configs_, staging_}) {
            if (!path.empty()) {
                std::error_code ignored;
                fs::remove_all(path, ignored);
            }
        }
    }

    void run() {
        beginning_ = Clock::now();
        if (separate_mux()) require(access((client_ / "wgtw_parallel_mux").c_str(), X_OK) == 0, "Mac native mux is not staged");
        // An explicit candidate must fail loudly when its binary is missing
        // instead of silently degrading to the per-process lanes.
        if (opts_.integrated_client) require(access((client_ / "wgtw_shared_runtime").c_str(), X_OK) == 0,
                                             "integrated client requires the staged shared runtime");
        if (shared_client()) require(access((client_ / "wgtw_shared_runtime").c_str(), X_OK) == 0,
                                     "Mac shared runtime is not staged");
        if (opts_.internet) require_direct(opts_.directory);
        startup_stage("relay_first_local_preflight");
        prepare_lanes();
        startup_stage("local_prepared");
        say("Starting through VK; no direct VPS control connection.");
        if(opts_.no_periodic_os_probes)
            say("Periodic tunnel test transfers disabled; startup verification retained.");
        while (!stopped) {
            const auto until_launch = std::chrono::ceil<std::chrono::milliseconds>(next_launch_ - Clock::now());
            const auto wait = launched_ < opts_.lanes && until_launch > 0ms
                ? std::min(200ms, until_launch) : 200ms;
            pump(static_cast<int>(wait.count()));
            if (stopped) break;
            const auto now = Clock::now();
            advance_startup(now);
            if ((lanes_.front().ready && (!opts_.internet || std::all_of(lanes_.begin(),lanes_.end(),[](const Lane& lane){return lane.disabled || (!lane.control.empty() && lane.allocation.has_value());})) && (!separate_mux() || mux_ready_)) && !wg_started_) start_wireguard();
            if (wg_started_ && !opts_.check && now - last_lease_ >= 5s) renew_mac_lease(now);
            if (wg_started_ && !opts_.check) check_route_ack();
            if (lanes_.front().ready && now - last_local_status_ >= std::chrono::seconds(opts_.metrics_interval)) sample_local(now);
            if (wg_started_ && now - last_metrics_ >= std::chrono::seconds(opts_.metrics_interval)) save_metrics(now);
            check_processes(now);
            if (!first_probe_ && now - beginning_ > std::chrono::seconds(150 + 5 * opts_.lanes))
                throw Error("connection startup deadline");
            if (first_probe_) {
                if (opts_.duration > 0 && (!opts_.check || handshake_) &&
                    now - *first_probe_ >= std::chrono::seconds(opts_.duration)) {
                    if (opts_.check) say("PASS: WireGuard handshake, tunnel ping and exact transfer.");
                    return;
                }
                if (now >= next_probe_ && !probe_active_ && !opts_.no_periodic_os_probes) {
                    if (opts_.check) {
                        send("wireguard", "probe");
                        probe_active_ = true;
                    } else if (!processes_.contains("osprobe")) {
                        start_os_probe();
                    }
                }
            }
        }
        say("Stopping the owned WireGuard/relay session.");
    }

    void note_operator_failure() {
        record_failure({{"component","operator"},{"monotonic_us",wgtw::diagnostics::now_us()}});
    }

    bool close() {
        closing_ = true;
        bool ok = true;
        auto attempt = [&](const char* step,const auto& action) {
            try { action(); }
            catch (...) {
                ok=false;
                say(std::string("Cleanup failed step=")+step);
                record_failure({{"component","cleanup"},{"step",step},{"monotonic_us",wgtw::diagnostics::now_us()}});
            }
        };
        if (auto it = processes_.find("osprobe"); it != processes_.end())
            it->second.child->signal_child(SIGTERM);
        if (auto it = processes_.find("admin"); it != processes_.end())
            it->second.child->signal_child(SIGTERM);
        if (!staging_.empty()) attempt("mac_stop",[&] { stop_mac(); });
        for (auto& [name, process] : processes_) {
            if (name == "osprobe" || name == "admin") continue;
            attempt("child_stop",[&] {
                if (!process.child->code()) {
                    try { process.child->send("stop"); }
                    catch (...) { if (!process.child->code()) throw; }
                }
            });
        }
        const auto deadline = Clock::now() + 12s;
        attempt("child_drain",[&] {
            for (;;) {
                pump(100);
                const bool active = std::any_of(processes_.begin(), processes_.end(),
                    [](auto& pair) { return !pair.second.child->code(); });
                if (!active || Clock::now() >= deadline) break;
            }
            pump(0);
            if (shared_client()) {
                const auto code = processes_.at("client_shared").child->code();
                require(code == 0, "shared client shutdown unconfirmed");
                for (int i = 0; i < launched_; ++i)
                    require(lanes_[i].drained && lanes_[i].joined,
                            "shared client lane drain or worker join unconfirmed");
            } else {
                for (int i = 0; i < launched_; ++i) {
                    const auto code = processes_.at(lane_name(i)).child->code();
                    require((code == 0 || code == 3) && lanes_[i].drained && lanes_[i].joined,
                            "client drain or worker join unconfirmed");
                }
            }
            if (auto it = processes_.find("mux"); it != processes_.end())
                require(it->second.child->code() == 0, "mux shutdown unconfirmed");
            if (auto it = processes_.find("wireguard"); it != processes_.end())
                require(it->second.child->code() == 0 && wireguard_closed_, "WireGuard shutdown unconfirmed");
        });
        if (!ok) say("Cleanup requires attention. Lease expiry remains active.");
        return ok;
    }

    void say(const std::string& line) const {
        std::cout << line << '\n' << std::flush;
        try { write_all(log_.value, line + "\n"); }
        catch (...) {} // A full log disk cannot interfere with lease cleanup.
    }

private:
    void startup_stage(const std::string& stage) const {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - beginning_);
        say("startup stage=" + stage + " elapsed_ms=" + std::to_string(elapsed.count()));
    }

    void record_failure(Json event) noexcept {
        try {
            if(failures_.size()==16) { failures_.erase(failures_.begin()+1); ++failures_overwritten_; }
            failures_.push_back(std::move(event));
            atomic_write(opts_.directory/"terminal.json",Json{{"events",failures_},{"overwritten",failures_overwritten_}}.dump());
        } catch(...) { try { say("Terminal diagnostics could not be saved."); } catch(...) {} }
    }

    bool parallel() const { return opts_.lanes > 1; }
    // Explicit candidate (opts_.integrated_client): the shared client process
    // embeds the mux plane on the stable WG endpoints 39201/39202, so no
    // separate mux process and no per-lane hop sockets exist. It is never
    // activated merely because a binary is staged.
    bool shared_client() const {
        return (parallel() || opts_.integrated_client) &&
               access((client_ / "wgtw_shared_runtime").c_str(), X_OK) == 0;
    }
    // Topology with a separate mux process and per-lane hop sockets; the
    // rollback path for every lane profile.
    bool separate_mux() const { return parallel() && !opts_.integrated_client; }
    // Topology using the fixed WG endpoints 39201/39202 and per-lane identity
    // ports (true for the integrated client even at one lane).
    bool fixed_wg_endpoints() const { return parallel() || opts_.integrated_client; }

    void set_mux_lane(int index, bool up) {
        if (opts_.integrated_client)
            send("client_shared", std::string(up ? "mux_up " : "mux_down ") + std::to_string(index));
        else
            send("mux", std::string(up ? "up " : "down ") + std::to_string(local_port(index)));
    }

    void send_lane(int index, const std::string& command) {
        if (shared_client())
            send("client_shared", command + " " + std::to_string(index));
        else
            send(lane_name(index), command);
    }

    void spawn(const std::string& name, const Args& args, const fs::path& cwd) {
        require(!processes_.contains(name), "duplicate child name");
        Process process{std::make_unique<Child>(args, cwd), {}};
        processes_.emplace(name, std::move(process));
    }

    void send(const std::string& name, const std::string& command) {
        processes_.at(name).child->send(command);
    }

    void prepare_lanes() {
        const auto base_config = client_ / "client.cfg";
        const auto original = protected_file(base_config, 16384);
        bool has_call_link = false;
        bool has_pool_settings = false;
        bool has_relay_first = false;
        std::istringstream base_lines(original);
        for (std::string line; std::getline(base_lines, line);) {
            const auto key = trim(line.substr(0, line.find('=')));
            has_relay_first |= key == "relay_first";
            has_call_link |= key == "vk_call_link_file";
            has_pool_settings |= key == "credential_pool_dir" || key == "credential_pool_slot";
        }

        require(!has_relay_first,"relay_first is owned by the operator; remove it from client.cfg");
        const bool pooled = has_call_link && !opts_.fresh_credentials;
        require(!has_pool_settings, "configure credential pooling through the Mac operator");
        std::string pool_path;
        if (pooled) {
            const auto pool_directory = opts_.directory / ".turn-credentials";
            pool_path = pool_directory.string();
            require(pool_path.size() <= 1024 && pool_path.find_first_of("\r\n") == pool_path.npos,
                    "invalid credential pool directory path");
            private_directory(pool_directory, true);
        }
        auto pattern = (client_ / ".session-XXXXXX").string();
        require(mkdtemp(pattern.data()) != nullptr, "could not create private lane configurations");
        configs_ = pattern;
        Args mux{(client_ / "wgtw_parallel_mux").string(), "--listen", "39201", "--peer", "39202"};
        for (int i = 0; i < opts_.lanes; ++i) {
            std::map<std::string, int> replacements;
            if (fixed_wg_endpoints()) {
                if (separate_mux()) mux.insert(mux.end(), {"--lane", std::to_string(local_port(i))});
                replacements = {{"local_bind_port", local_port(i)}, {"wg_peer_port", 39201},
                                {"server_media_port", 56671 + i}};
            }
            std::set<std::string> replaced;
            std::istringstream lines(original);
            std::string line, config;
            while (std::getline(lines, line)) {
                const auto key = trim(line.substr(0, line.find('=')));
                if (auto it = replacements.find(key); it != replacements.end()) {
                    line = key + "=" + std::to_string(it->second);
                    require(replaced.insert(key).second, "duplicate lane configuration port");
                }
                config += line + "\n";
            }
            require(replaced.size() == replacements.size(), "missing lane configuration ports");
            if (pooled) {
                constexpr int lanes_per_credential = 4;
                config += "credential_pool_dir=" + pool_path + "\ncredential_pool_slot=" +
                          std::to_string(i / lanes_per_credential) + "\n";
            }
            config += "relay_first=on\n";
            if(opts_.internet)config += "route_handshake=on\n";
            lanes_[i].config = configs_ / (lane_name(i) + ".cfg");
            atomic_write(lanes_[i].config, config);
        }
        if (opts_.paced_uplink) {
            const Args pacing{"--pace-kib", "247", "--burst-bytes", "16384",
                "--overhead-bytes", "30", "--queue-packets", "512",
                "--queue-bytes", "524288", "--queue-ms", "40"};
            if (separate_mux())
                mux.insert(mux.end(), pacing.cbegin(), pacing.cend());
            // The integrated client plane selects the same paced profile
            // through the shared runtime's explicit pacing option.
        }
        if (separate_mux()) spawn("mux", mux, client_);
    }

    void advance_startup(Clock::time_point now) {
        if (launched_ == opts_.lanes || now < next_launch_) return;
        if(launched_>0 && !lanes_.front().ready)return;
        if (shared_client()) {
            Args shared{(client_ / "wgtw_shared_runtime").string(), "client"};
            if (opts_.integrated_client) {
                shared.insert(shared.end(), {"--integrated", "39201:39202"});
                if (opts_.paced_uplink)
                    shared.insert(shared.end(), {"--integrated-pacing", "paced"});
            }
            for (int i = 0; i < opts_.lanes; ++i)
                shared.insert(shared.end(), {"--config", lanes_[i].config.string()});
            spawn("client_shared", shared, client_);
            startup_stage("client_shared_spawn");
            launched_ = opts_.lanes;
            next_launch_ = now + 500ms;
            return;
        }
        const auto pending = std::count_if(lanes_.begin(), lanes_.begin() + launched_,
                                           [](const Lane& lane) { return !lane.disabled && !lane.allocation; });
        if (pending >= 2) return;
        spawn(lane_name(launched_), {(client_ / "wgtw_runtime").string(), "client", "--config",
              lanes_[launched_].config.string()}, client_);
        startup_stage(lane_name(launched_) + "_spawn");
        ++launched_;
        next_launch_ = now + 500ms;
    }

    void fail_if_server_stopped() {
        const auto state=status_.value("state",std::string{});
        if(state=="failed" || state=="stopped") {
            record_failure(wgtw::diagnostics::server_record(status_));
            say("VPS session stopped reason="+wgtw::diagnostics::reason(status_.value("reason",Json())));
            try { save_metrics(Clock::now()); } catch(...) {}
            throw Error("VPS session stopped");
        }
    }

    void disable(int i) {
        auto& lane = lanes_[i];
        if (lane.disabled) return;
        set_mux_lane(i,false);
        lane.disabled = true;
        lane.stop_deadline = Clock::now() + 8s;
        if (wg_started_ && lane.repair_attempts < 2)
            lane.next_repair = Clock::now() + 2s;
        if (shared_client()) {
            send_lane(i, "stop_lane");
        } else {
            auto& process = *processes_.at(lane_name(i)).child;
            if (!process.code()) {
                try { process.send("stop"); }
                catch (...) { process.signal_child(SIGTERM); }
            }
        }
        say("Relay lane " + std::to_string(i + 1) + " disabled.");
        require(std::any_of(lanes_.begin(), lanes_.end(), [](const Lane& l) { return !l.disabled; }),
                "all relay lanes failed");
    }

    void start_wireguard() {
        startup_stage("wireguard_start");
        const auto profile_path = client_ / "wireguard.json";
        if (fixed_wg_endpoints()) for (int i = 0; i < launched_; ++i) if(lanes_[i].ready)set_mux_lane(i,true);
        if (opts_.check) {
            auto check_path=profile_path;
            if(fixed_wg_endpoints()) {
                auto check_profile=parse_json(protected_file(profile_path,8192));
                check_profile["endpoint_port"]=39201;check_profile["listen_port"]=39202;
                check_path=configs_/"wireguard-check.json";atomic_write(check_path,check_profile.dump());
            }
            spawn("wireguard", {(client_ / "wgtw-wireguard").string(), "-mode", "check", "-config",
                                  check_path.string()}, client_);
            wg_started_ = true;
            return;
        }
        auto profile = parse_json(protected_file(profile_path, 8192));
        profile.erase("direct_ipv4");
        if (!opts_.direct_ipv4.empty()) profile["direct_ipv4"] = opts_.direct_ipv4;
        if(fixed_wg_endpoints()){profile["endpoint_port"]=39201;profile["listen_port"]=39202;}
        if (opts_.internet) {
            require_direct(opts_.directory);
            Json bypass = Json::array();
            for (const auto& lane : lanes_) {
                if(lane.disabled)continue;
                require(!lane.control.empty(), "TURN control endpoint missing for route bypass");
                bypass.push_back(lane.control);
            }
            profile["internet_bypass"] = bypass;
        } else profile.erase("internet_bypass");

        const auto key = protected_file(profile.at("private_key_file").get<std::string>(), 256);
        const auto base = fs::path("/private/tmp") / ("wgtw-" + std::to_string(geteuid()));
        private_directory(base, true);
        auto pattern = (base / "launch-XXXXXX").string();
        require(mkdtemp(pattern.data()) != nullptr, "could not create private launch directory");
        staging_ = pattern;
        const auto& staging = staging_;
        const auto key_path = staging / "client.key";
        const auto lease = staging / "lease.json";
        const auto status = staging / "status.json";
        const auto path = staging / "install.json";
        atomic_write(lease, Json{{"sequence", 0}, {"stop", false}}.dump());
        atomic_write(status, "{}");
        atomic_write(key_path, key);
        const auto manifest = Json{{"uid", geteuid()}, {"profile", profile},
            {"key_source", key_path.string()}, {"key_sha256", digest(key)},
            {"lease", lease.string()}, {"status", status.string()}}.dump();
        atomic_write(path, manifest);
        if (fixed_wg_endpoints()) for (int i = 0; i < launched_; ++i) if(lanes_[i].ready)set_mux_lane(i,true);

        if (opts_.use_helper) {
            // App mode: the admin-approved launchd helper performs the same
            // digest-bound activation without a per-connection prompt. The
            // socket is the installed daemon's unless a fixture overrides it.
            const auto response = wgtw::mac_helper::activate(
                opts_.helper_socket.value_or(std::filesystem::path(
                    wgtw::mac_helper::kDefaultSocket)),
                path, digest(manifest));
            require(response.ok, "Mac helper activation failed");
            interface_ = response.payload.at("interface").get<std::string>();
            admin_pid_ = number(response.payload.at("pid").dump(), 2, 2147483647);
            require(std::regex_match(interface_, std::regex("utun[0-9]+")), "invalid helper readiness");
            startup_stage("mac_interface_active");
            say("Mac interface active. Checking the tunnel.");
            start_os_probe();
        } else {
            const auto shell = "cd /private/tmp && " + quote(admin_binary.string()) + " " +
                quote(path.string()) + " " + quote(digest(manifest));
            const auto apple = "do shell script " + Json(shell).dump() + " with administrator privileges";
            say("macOS administrator authentication is needed for the isolated WireGuard interface.");
            spawn("admin", {"/usr/bin/osascript", "-e", apple}, opts_.directory);
        }
        wg_started_ = true;
        last_lease_ = Clock::now();
    }

    void write_mac_lease(bool stop) {
        Json lease{{"sequence", ++sequence_}, {"stop", stop}};
        if (route_inflight_) {
            lease["route_sequence"] = route_inflight_->first;
            lease["route_host"] = route_inflight_->second;
        }
        atomic_write(staging_ / "lease.json", lease.dump());
    }

    void renew_mac_lease(Clock::time_point now) {
        write_mac_lease(false);
        last_lease_ = now;
    }

    void stop_mac() {
        atomic_write(staging_ / "lease.json", Json{{"sequence", 0}, {"stop", true}}.dump());
        fs::remove(staging_ / "client.key");
        fs::remove(staging_ / "install.json");
        if (!admin_pid_) return;
        const auto end = Clock::now() + 8s;
        while (Clock::now() < end) {
            const auto result = command({"/bin/ps", "-p", std::to_string(admin_pid_), "-o", "comm="},
                                        opts_.directory, 2s, 4096, {}, true);
            const auto executable = opts_.use_helper
                ? fs::path(wgtw::mac_helper::kInstallDirectory) / "private/bin/wgtw-wireguard"
                : admin_binary.parent_path() / "wgtw-wireguard";
            if (result.code || result.output.find(executable.string()) == std::string::npos) return;
            std::this_thread::sleep_for(100ms);
        }
        throw Error("owned Mac interface did not stop");
    }

    void request_route_exception(const std::string& host, int lane) {
        require(route_waiting_.size() < static_cast<std::size_t>(opts_.lanes), "route request budget exceeded");
        auto& lanes = route_waiting_[host];
        lanes.push_back(lane);
        if (route_inflight_) return;
        route_inflight_ = {++route_sequence_, host};
        write_mac_lease(false);
    }

    void check_route_ack() {
        if (!route_inflight_ || staging_.empty()) return;
        try {
            const auto status = parse_json(protected_file(staging_ / "status.json", 4096));
            if (!status.contains("route_ack_sequence") || !status.contains("route_ack_host") ||
                status.at("route_ack_sequence") != route_inflight_->first ||
                status.at("route_ack_host") != route_inflight_->second)
                return;
            const auto host = route_inflight_->second;
            const auto it = route_waiting_.find(host);
            require(it != route_waiting_.end(), "route acknowledgment without waiter");
            for (const auto index : it->second)
                send_lane(index, "route_ready");
            route_waiting_.erase(it);
            route_inflight_.reset();
            for (const auto& [next_host, waiting] : route_waiting_) {
                if (!waiting.empty()) {
                    route_inflight_ = {++route_sequence_, next_host};
                    write_mac_lease(false);
                    break;
                }
            }
        } catch (const Error&) {
            // The root helper may be between its atomic status-file writes.
        }
    }

    void start_os_probe() {
        Args args{executable().string(), "--os-probe", opts_.directory.string(), interface_};
        if (opts_.internet) {
            std::istringstream config(protected_file(client_/"client.cfg",16384));std::string line;
            while(std::getline(config,line))if(line.starts_with("server_media_address=")) {
                args.push_back(ipv4(trim(line.substr(21))));break;
            }
            require(args.size()==5,"server address missing for tunneled exit probe");
        }
        spawn("osprobe", args, opts_.directory);
        probe_active_ = true;
        os_probe_done_ = false;
        os_probe_periodic_ = first_probe_.has_value();
        os_probe_failure_stage_ = "unknown";
    }

    void note_probe() {
        probe_active_ = false;
        const auto now = Clock::now();
        if (!first_probe_) {
            first_probe_ = now;
            startup_stage("first_probe_pass");
        }
        if (const auto recovery = os_probe_policy_.passed(); recovery.attempts > 0)
            say("os_probe_recovered attempts=" + std::to_string(recovery.attempts) +
                " stage=" + recovery.stage);
        next_probe_ = now + 150s;
    }

    void runtime_line(int i, const std::string& line) {
        auto& lane = lanes_[i];
        if (line.starts_with("closed drained=1")) lane.drained = true;
        if (line.starts_with("bootstrap_closed joined=1")) lane.joined = true;
        if (closing_) return;

        if (line == "bootstrap_started" || line == "bootstrap_ready") {
            startup_stage(lane_name(i) + "_" + line);
        } else if (line == "credential_pool hit" || line == "credential_pool mint") {
            startup_stage(lane_name(i) + (line.ends_with("hit") ? "_credential_pool_hit" : "_credential_pool_mint"));
        } else if (line.starts_with("turn_control ")) {
            require(lane.control.empty(), "unexpected TURN control endpoint");
            lane.control = ipv4(line.substr(13));
            if (opts_.internet && lanes_[i].config != fs::path{} && wg_started_) {
                request_route_exception(lane.control, i);
            } else if (lanes_[i].config != fs::path{} && opts_.internet) {
                send_lane(i, "route_ready");
            }
        } else if (line.starts_with("relay_ready ")) {
            require(!lane.allocation, "unexpected relay allocation");
            std::istringstream fields(line.substr(12));
            std::string address, port, extra;
            require((fields >> address >> port) && !(fields >> extra), "invalid relay allocation");
            lane.allocation = {ipv4(address), number(port, 1024, 65535)};
            startup_stage(lane_name(i) + "_relay_ready");
        } else if (line == "media_ready") {
            lane.ready = true;
            if(fixed_wg_endpoints() && wg_started_)set_mux_lane(i,true);
            startup_stage(lane_name(i) + "_media_ready");
        } else if (line.starts_with("status ")) {
            // The runtime status protocol emits counters, never packet or credential contents.
            lane.status = line;
            lane.status_sample = Clock::now();
            const auto misses = status_counter(line, "probe_misses");
            const auto replies = status_counter(line, "probe_replies");
            if (misses.has_value() && replies.has_value()) {
                if (lane.health_sampled) {
                    if (*misses > lane.last_probe_misses && *replies == lane.last_probe_replies)
                        lane.consecutive_probe_loss = std::min<unsigned>(lane.consecutive_probe_loss + 1, 3);
                    else if (*replies > lane.last_probe_replies)
                        lane.consecutive_probe_loss = 0;
                }
                lane.last_probe_misses = *misses;
                lane.last_probe_replies = *replies;
                lane.health_sampled = true;
                if (lane.consecutive_probe_loss >= 2 && wg_started_ && opts_.lanes > 2) {
                    say("Relay lane " + std::to_string(i + 1) +
                        " degraded by authenticated probe loss.");
                    disable(i);
                }
            }
        } else if (line.starts_with("failed ") || line.starts_with("bootstrap_failed ")) {
            wgtw::diagnostics::Terminal terminal;terminal.observe(line);
            record_failure(terminal.record("runtime",i,-1,0));
            if ((!wg_started_ && i==0) || opts_.lanes <= 2) {
                if (std::regex_match(line, std::regex("(?:bootstrap_failed|failed) category=[a-z_]+(?: stage=[a-z_]+ reason=[a-z_]+)? code=[0-9]+")))
                    throw Error(line);
                throw Error("relay runtime failed");
            }
            disable(i);
        }
    }

    void handle_line(const std::string& name, const std::string& line) {
        if (name == "client_shared") {
            // The shared runtime also emits the embedded plane's bounded
            // global status record; lane records keep the lane_ contract.
            if (line.starts_with("mux_status ")) {
                if (!closing_) mux_ = parse_json(line.substr(11));
                return;
            }
            auto record = shared_lane_record(line, opts_.lanes);
            require(record.has_value(), "invalid shared runtime record");
            runtime_line(record->first, record->second);
        } else if (name.starts_with("client")) {
            const auto index = name == "client" ? 0 :
                number(std::string_view(name).substr(6), 2, opts_.lanes) - 1;
            runtime_line(index, line);
        } else if (name == "mux") {
            if (line == "ready") mux_ready_ = true;
            else if (line.starts_with("fatal component=mux ")) {
                local_mux_failure_.observe(line);
                record_failure(local_mux_failure_.record("mux",-1,-1,0));
            }
            else if (!closing_ && line.starts_with('{')) mux_ = parse_json(line);
            else if (!closing_) {
                local_mux_failure_.observe(line);
                record_failure(local_mux_failure_.record("mux",-1,-1,0));
                throw Error("local parallel mux failed");
            }
        } else if (name == "wireguard") {
            if (line == "wireguard_closed") wireguard_closed_ = true;
            if (closing_) return;
            if (line.starts_with("wireguard_route_ready ")) {
                const auto host = line.substr(22);
                const auto it = route_waiting_.find(host);
                require(it != route_waiting_.end(), "unexpected WireGuard route exception");
                for (const auto index : it->second)
                    send_lane(index, "route_ready");
                route_waiting_.erase(it);
            } else if (line.starts_with("wireguard_ready ")) {
                send(name, "probe");
                probe_active_ = true;
            } else if (line.starts_with("wireguard_status ")) {
                wireguard_ = parse_json(line.substr(17));
                if (wireguard_.contains("last_handshake_time_sec")) {
                    const auto& time = wireguard_.at("last_handshake_time_sec");
                    const auto value = time.is_string() ? time.get<std::string>() : time.dump();
                    handshake_ = value != "0" && !value.empty();
                }
            } else if (line.starts_with("wireguard_file_pass ")) {
                note_probe();
                say(line);
            } else if (line.starts_with("wireguard_ping_pass ")) say(line);
            else if (line.starts_with("wireguard_failed:")) throw Error("WireGuard check failed");
        } else if (!closing_ && name == "admin") {
            const auto value = parse_json(line);
            require(!value.contains("error") && !admin_pid_, "native Mac interface setup failed");
            interface_ = value.at("interface").get<std::string>();
            admin_pid_ = number(value.at("pid").dump(), 2, 2147483647);
            require(std::regex_match(interface_, std::regex("utun[0-9]+")), "invalid native Mac readiness");
            startup_stage("mac_interface_active");
            say("Mac interface active. Checking the tunnel.");
            start_os_probe();
        } else if (!closing_ && name == "osprobe") {
            if ((opts_.internet && line == "Public IPv4 exit verified: VPS IP matches.") ||
                (!opts_.internet && line.starts_with("wireguard_os_file_pass "))) {
                os_probe_done_ = true;
                note_probe();
            }
            constexpr std::string_view prefix = "os_probe_failed stage=";
            if (line.starts_with(prefix)) {
                const auto stage = std::string_view(line).substr(prefix.size());
                const auto known = std::find(os_probe_stages.begin(), os_probe_stages.end(), stage);
                if (known != os_probe_stages.end())
                    os_probe_failure_stage_ = *known;
            }
            if (line.starts_with("wireguard_os_ping_pass ") || line.starts_with("wireguard_os_file_pass ") ||
                line.starts_with("Public IPv4 exit verified:")) say(line);
        }
    }

    void read_lines(const std::string& name, Process& process) {
        process.child->read_output([&](std::string_view chunk) {
            for (const auto ch : chunk) {
                if (ch == '\n') {
                    auto line = trim(std::exchange(process.partial, {}));
                    if (!line.empty()) handle_line(name, line);
                } else {
                    require(process.partial.size() < 16384, "bounded child output exceeded");
                    process.partial.push_back(ch);
                }
            }
        });
    }

    void pump(int milliseconds) {
        std::vector<pollfd> fds;
        std::vector<std::string> names;
        for (const auto& [name, process] : processes_) {
            if (const auto fd = process.child->output(); fd >= 0) {
                fds.push_back({fd, POLLIN, 0});
                names.push_back(name);
            }
        }
        const auto result = poll(fds.data(), fds.size(), milliseconds);
        if (result < 0 && errno != EINTR) throw Error("operator poll failed");
        if (result <= 0) return;
        for (std::size_t i = 0; i < fds.size(); ++i)
            if (fds[i].revents) read_lines(names[i], processes_.at(names[i]));
    }

    void check_processes(Clock::time_point now) {
        std::vector<int> repair_indices;
        bool probe_exited = false;
        for (auto& [name, process] : processes_) {
            const auto code = process.child->code();
            if (name == "client_shared") {
                if (!code)
                    continue;
            } else if (name.starts_with("client")) {
                const auto index = name == "client" ? 0 :
                    number(std::string_view(name).substr(6), 2, opts_.lanes) - 1;
                const auto& lane = lanes_[index];
                if (lane.disabled) {
                    if (!code && now >= lane.stop_deadline) process.child->signal_child(SIGKILL);
                    if (code && now >= lane.next_repair && lane.repair_attempts < 2 &&
                        !closing_ && wg_started_) {
                        auto& repair_lane = lanes_[index];
                        ++repair_lane.repair_attempts;
                        repair_lane.disabled = false;
                        repair_lane.ready = false;
                        repair_lane.drained = false;
                        repair_lane.joined = false;
                        repair_lane.allocation.reset();
                        repair_lane.control.clear();
                        repair_lane.status.clear();
                        repair_indices.push_back(index);
                    }
                    continue;
                }
                if (code && wg_started_ && opts_.lanes > 2) {
                    read_lines(name, process);
                    record_failure(wgtw::diagnostics::Terminal{}.record("runtime",index,*code,process.child->termination_signal()));
                    disable(index);
                    continue;
                }
            }
            if (!code) continue;
            read_lines(name, process);
            auto tail = trim(std::exchange(process.partial, {}));
            if (!tail.empty()) handle_line(name, tail);
            if (name == "admin" && (*code != 0 || !admin_pid_))
                record_failure(wgtw::diagnostics::Terminal{}.record(name, -1, *code, process.child->termination_signal()));
            if (name == "osprobe")
                probe_exited = true;
            if (name == "osprobe" && (*code != 0 || !os_probe_done_)) {
                const std::string phase = os_probe_periodic_ ? "periodic" : "startup";
                const auto decision = os_probe_policy_.failed(
                    os_probe_periodic_ ? wgtw::diagnostics::ProbePhase::periodic
                                       : wgtw::diagnostics::ProbePhase::startup,
                    os_probe_failure_stage_);
                auto failure = wgtw::diagnostics::Terminal{}.record(name, -1, *code, process.child->termination_signal());
                failure["phase"] = phase;
                failure["stage"] = os_probe_failure_stage_;
                failure["hook_target"] = opts_.lanes;
                failure["attempts"] = decision.attempt;
                failure["outcome"] = decision.kind == wgtw::diagnostics::ProbeDecision::Kind::teardown
                    ? "shutdown" : "retry_scheduled";
                record_failure(std::move(failure));
                if (decision.kind == wgtw::diagnostics::ProbeDecision::Kind::teardown)
                    throw Error("OS tunnel probe failed during " + phase + " at " +
                                std::string(os_probe_failure_stage_) + " (" + decision.reason + ")");
                // Bounded retry: keep the session up — traffic keeps flowing —
                // and re-run the probe after the policy's short delay.
                probe_active_ = false;
                next_probe_ = Clock::now() + os_probe_policy_.retry_delay();
                say("os_probe_degraded attempt=" + std::to_string(decision.attempt) +
                    " stage=" + std::string(os_probe_failure_stage_) +
                    " (" + decision.reason + ")");
            }
            if(name!="admin" && name!="osprobe") {
                const auto diagnostic=name=="mux"?local_mux_failure_:wgtw::diagnostics::Terminal{};
                const auto component=name=="mux"?"mux":name=="wireguard"?"wireguard":"runtime";
                record_failure(diagnostic.record(component,-1,*code,process.child->termination_signal()));
                say("Child exited component="+std::string(component)+
                    " code="+std::to_string(*code)+" signal="+std::to_string(process.child->termination_signal()));
            }
            if (name == "admin") require(*code == 0 && admin_pid_, "Mac administrator setup failed or was cancelled");
            else if (name != "osprobe") throw Error(name + " exited with code " + std::to_string(*code));
        }
        // A reaped child keeps returning its exit code. Consume it once so
        // subsequent supervision ticks cannot spend the retry budget on it.
        if (probe_exited)
            processes_.erase("osprobe");
        if (shared_client() && !closing_ && wg_started_) {
            for (int index = 0; index < opts_.lanes; ++index) {
                auto& lane = lanes_[index];
                if (lane.disabled && now >= lane.next_repair && lane.repair_attempts < 2) {
                    ++lane.repair_attempts;
                    lane.disabled = false;
                    lane.ready = false;
                    lane.drained = false;
                    lane.joined = false;
                    lane.allocation.reset();
                    lane.control.clear();
                    lane.status.clear();
                    send("client_shared", "repair " + std::to_string(index));
                    startup_stage(lane_name(index) + "_repair_spawn");
                }
            }
        }
        for (const auto index : repair_indices) {
            const auto name=lane_name(index);
            processes_.erase(name);
            spawn(name, {(client_ / "wgtw_runtime").string(), "client", "--config",
                         lanes_[index].config.string()}, client_);
            startup_stage(name + "_repair_spawn");
        }
    }

    void sample_local(Clock::time_point now) {
        if (shared_client()) {
            if (!processes_.at("client_shared").child->code())
                send("client_shared", "status");
        } else {
            for (int i = 0; i < launched_; ++i) {
                auto& process = *processes_.at(lane_name(i)).child;
                if (!lanes_[i].disabled && !process.code()) process.send("status");
            }
        }
        if (separate_mux())
            send("mux", "status");
        else if (opts_.integrated_client && !processes_.at("client_shared").child->code())
            send("client_shared", "mux_status");
        if (opts_.check && wg_started_ && !probe_active_) send("wireguard", "status");
        last_local_status_ = now;
    }

    void save_metrics(Clock::time_point now) {
        // RPCs may have completed since the loop timestamp was captured.
        now = Clock::now();
        if (!staging_.empty() && admin_pid_) {
            try { wireguard_ = parse_json(protected_file(staging_ / "status.json", 4096)); }
            catch (...) {} // Concurrent status write. Keep the previous sample.
        }
        Json sample{{"elapsed", std::chrono::duration_cast<std::chrono::seconds>(now - beginning_).count()},
            {"wireguard", status_.value("wireguard", Json())},
            {"transport", status_.value("transport", Json())},
            {"resources", status_.value("resources", Json())},
            {"sample_monotonic_us", std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count()},
            {"client_transport", lanes_.front().status}, {"client_wireguard", wireguard_}};
        sample["vps_response_age_ms"]=nullptr;sample["control_path"]="vk_relay";
        if(status_.contains("child_diagnostics")) sample["server_failure"]=wgtw::diagnostics::server_record(status_);
        if (parallel()) {
            Json client_lanes = Json::object();
            Json client_ages = Json::object();
            for (int i = 0; i < opts_.lanes; ++i) {
                client_lanes[lane_name(i)] = lanes_[i].status;
                if (!lanes_[i].status.empty())
                    client_ages[lane_name(i)] = std::chrono::duration_cast<std::chrono::milliseconds>(
                        now - lanes_[i].status_sample).count();
            }
            sample.update(Json{{"client_lanes", client_lanes}, {"client_status_age_ms", client_ages}, {"client_mux", mux_},
                {"server_lanes", status_.value("lanes", Json())}, {"server_mux", status_.value("mux", Json())}});
        }
        const std::size_t sample_cap = opts_.metrics_interval < 30 ? 128 : 64;
        if (metrics_.size() == sample_cap) metrics_.erase(metrics_.begin());
        metrics_.push_back(std::move(sample));
        atomic_write(opts_.directory / "metrics.json", Json{{"samples", metrics_}}.dump());
        last_metrics_ = now;
    }

    Options opts_;
    fs::path client_;
    Fd lock_, log_;
    std::vector<Lane> lanes_;
    std::map<std::string, Process> processes_;
    std::map<std::string, std::vector<int>> route_waiting_;
    std::optional<std::pair<std::uint64_t, std::string>> route_inflight_;
    std::uint64_t route_sequence_ = 0;
    fs::path configs_, staging_;
    std::string interface_;
    int launched_ = 0;
    int admin_pid_ = 0;
    std::uint64_t sequence_ = 0;
    Clock::time_point beginning_{}, next_launch_{},
        last_lease_{}, last_local_status_{}, last_metrics_{}, next_probe_{};
    std::optional<Clock::time_point> first_probe_;
    Json status_ = Json::object(), mux_, wireguard_;
    Json metrics_ = Json::array();
    Json failures_=Json::array();
    std::uint64_t failures_overwritten_=0;
    wgtw::diagnostics::Terminal local_mux_failure_;
    bool mux_ready_ = false, wg_started_ = false;
    std::string_view os_probe_failure_stage_ = "unknown";
    bool os_probe_periodic_ = false;
    wgtw::diagnostics::OsProbePolicy os_probe_policy_;
    bool wireguard_closed_ = false, probe_active_ = false, handshake_ = false, os_probe_done_ = false, closing_ = false;
};

void on_stop(int) { stopped = 1; }

#ifdef WGTW_SHARED_RECORD_FIXTURE
// Test-only entry point drives the production router with real child output.
// Closing mode preserves parsing/drain accounting without routes or activation.
void shared_record_fixture(const fs::path& directory) {
    Options opts;
    opts.directory=fs::canonical(directory);
    Operator consumer(opts);
    consumer.closing_=true;
    bool failed=false;
    std::string line;
    char ch;
    while(std::cin.get(ch)) {
        if(ch!='\n') {
            require(line.size()<16384,"bounded child output exceeded");
            line.push_back(ch);
            continue;
        }
        consumer.handle_line("client_shared",line);
        if(line=="lane_failed index=0 category=turn_channel code=403") failed=true;
        line.clear();
    }
    require(line.empty() && failed && consumer.lanes_[0].drained,
            "shared TURN failure or drain record missing");
}
#endif

void process_fixture() {
    const auto directory = fs::current_path();
    const auto result = command({"/usr/bin/printf", "%s", "one\ntwo\n"}, directory, 3s, 64);
    require(result.code == 0 && result.output == "one\ntwo\n", "child output fixture failed");
    Child child({"/bin/cat"}, directory);
    child.send("probe");
    child.close_input();
    auto output = std::string{};
    const auto end = Clock::now() + 3s;
    while (Clock::now() < end && !child.code()) {
        child.read_output([&](std::string_view chunk) { output += chunk; });
        std::this_thread::sleep_for(10ms);
    }
    child.read_output([&](std::string_view chunk) { output += chunk; });
    require(child.code() == 0 && output == "probe\n", "child control pipe fixture failed");
    bool bounded = false;
    try { command({"/usr/bin/printf", "%s", "over budget"}, directory, 3s, 4); }
    catch (const Error&) { bounded = true; }
    require(bounded, "command output limit fixture failed");
    const auto started = Clock::now();
    bool timed_out = false;
    try { command({"/bin/sleep", "10"}, directory, 1s); }
    catch (const Error&) { timed_out = true; }
    require(timed_out && Clock::now() - started < 3s, "command timeout fixture failed");
    require(route_matches("    interface:\t utun16 \n", "utun16") &&
            !route_matches("    interface: utun16\n", "utun1"), "route matching fixture failed");
    require(quote("a'b") == "'a'\\''b'", "shell option escaping fixture failed");
    auto pattern = (fs::temp_directory_path() / "wgtw-operator-test-XXXXXX").string();
    require(mkdtemp(pattern.data()) != nullptr, "could not create fixture directory");
    struct Cleanup {
        fs::path path;
        ~Cleanup() { std::error_code ignored; fs::remove_all(path, ignored); }
    } fixture{pattern};
    {
        Options opts;
        opts.directory = fixture.path / "probe-supervisor";
        opts.internet = true;
        fs::create_directory(opts.directory);
        Operator session(std::move(opts));
        session.first_probe_ = Clock::now();
        session.os_probe_periodic_ = true;
        auto reap_probe = [&](const Args& args) {
            session.probe_active_ = true;
            session.os_probe_done_ = false;
            session.spawn("osprobe", args, session.opts_.directory);
            auto& probe = *session.processes_.at("osprobe").child;
            const auto deadline = Clock::now() + 3s;
            while (!probe.code() && Clock::now() < deadline)
                session.pump(10);
            require(probe.code().has_value(), "probe fixture child did not exit");
            session.check_processes(Clock::now());
        };
        reap_probe({"/bin/sh", "-c", "printf 'os_probe_failed stage=peer_ping\\n'; exit 1"});
        const auto retry_at = session.next_probe_;
        for (int tick = 0; tick < 4; ++tick)
            session.check_processes(Clock::now());
        require(session.failures_.size() == 1 && session.failures_.back().at("attempts") == 1 &&
                    session.next_probe_ == retry_at && !session.processes_.contains("osprobe"),
                "one failed probe must schedule exactly one retry");
        reap_probe({"/usr/bin/printf", "%s\\n", "Public IPv4 exit verified: VPS IP matches."});
        require(!session.os_probe_policy_.degraded() && session.failures_.size() == 1 &&
                    protected_file(session.opts_.directory / "session.log", 16384)
                        .find("os_probe_recovered attempts=1 stage=peer_ping") != std::string::npos,
                "a passing child did not recover the periodic health check");
    }
    char exe[] = "wgtw_mac_operator", flag[] = "--operator-dir", dir[] = ".";
    char internet[] = "--internet-ipv4", thirty[] = "--experimental-30", forty[] = "--experimental-40",
         sixty[] = "--experimental-60";
    char fresh[] = "--fresh-credentials";
    char* profile_args[]{exe, flag, dir, internet, thirty, sixty};
    require(options(5, profile_args).lanes == 30, "30-lane profile fixture failed");
    profile_args[4] = forty;
    require(options(5, profile_args).lanes == 40, "40-lane profile fixture failed");
    profile_args[4] = sixty;
    require(options(5, profile_args).lanes == 60, "60-lane profile fixture failed");
    char pool[] = "--pool", twenty_nine[] = "29", thirty_value[] = "30";
    char* pool_args[]{exe, flag, dir, internet, pool, twenty_nine};
    require(options(6, pool_args).lanes == 29, "pool 29 fixture failed");
    pool_args[5] = thirty_value;
    bool pool_over_limit = false;
    try { (void)options(6, pool_args); }
    catch (const Error&) { pool_over_limit = true; }
    require(pool_over_limit, "pool above 29 accepted");
    profile_args[4] = thirty;
    bool conflicting_profiles = false;
    try { (void)options(6, profile_args); }
    catch (const Error&) { conflicting_profiles = true; }
    require(conflicting_profiles, "conflicting lane profiles accepted");
    profile_args[5] = fresh;
    require(!options(5, profile_args).fresh_credentials && options(6, profile_args).fresh_credentials,
            "credential pool rollback option fixture failed");
    char no_periodic[]="--no-periodic-os-probes";
    profile_args[5]=no_periodic;
    require(!options(5,profile_args).no_periodic_os_probes && options(6,profile_args).no_periodic_os_probes,
            "periodic OS probe selection fixture failed");
    char* invalid_no_periodic[]{exe,flag,dir,no_periodic};
    bool refused_no_periodic=false;
    try { (void)options(4,invalid_no_periodic); } catch(const Error&) { refused_no_periodic=true; }
    require(refused_no_periodic,"disabled periodic OS probes outside internet mode");
    char paced[] = "--paced-uplink", interval[] = "--metrics-interval", one[] = "1", zero[] = "0";
    char* diagnostic_args[]{exe, flag, dir, internet, thirty, paced, interval, one};
    require(options(8, diagnostic_args).paced_uplink &&
            options(8, diagnostic_args).metrics_interval == 1, "profiling options fixture failed");
    diagnostic_args[7] = zero;
    bool invalid_interval = false;
    try { (void)options(8, diagnostic_args); } catch (const Error&) { invalid_interval = true; }
    require(invalid_interval, "zero metrics interval accepted");
    auto ready_record = shared_lane_record("lane_media_ready index=3", 40);
    require(ready_record && ready_record->first == 3 && ready_record->second == "media_ready",
            "shared runtime record fixture failed");
    auto failed_record = shared_lane_record("lane_failed index=1 category=turn_allocation code=401", 40);
    require(failed_record && failed_record->first == 1 &&
            failed_record->second == "failed category=turn_allocation code=401",
            "shared runtime failure record fixture failed");
    auto status_record = shared_lane_record("lane_status index=0 probes_sent=2 probe_replies=2", 40);
    require(status_record && status_record->second == "status probes_sent=2 probe_replies=2",
            "shared runtime status record fixture failed");
    auto closed_record = shared_lane_record("lane_closed index=39 drained=1 category=none code=0", 40);
    require(closed_record && closed_record->first == 39 &&
            closed_record->second == "closed drained=1 category=none code=0",
            "shared runtime drain record fixture failed");
    require(!shared_lane_record("lane 0 media_ready", 40) && !shared_lane_record("lane_ index=0", 40) &&
            !shared_lane_record("lane_media_ready index=40", 40) &&
            !shared_lane_record("lane_media_ready lane=0", 40) &&
            !shared_lane_record("media_ready index=0", 40),
            "malformed shared runtime record accepted");
    Options diagnostic_options;diagnostic_options.directory=fixture.path/"operator";
    fs::create_directory(diagnostic_options.directory);
    {
        Operator diagnostic(diagnostic_options);
        wgtw::diagnostics::Terminal terminal;
        terminal.observe("fatal component=mux category=system operation=receive code=111");
        auto child=terminal.record("mux",-1,1,0);
        child["private_text"]="synthetic-secret-never-log";
        diagnostic.status_={{"state","stopped"},{"reason","mux_exited"},{"drained",false},
            {"rule_removed",true},{"child_diagnostics",Json::array({child})}};
        bool failed=false;
        try {diagnostic.fail_if_server_stopped();} catch(const Error&) {failed=true;}
        require(failed,"stopped server did not fail");
        for(int i=0;i<20;++i) diagnostic.record_failure({{"component","cleanup"},{"step","child_drain"}});
        const auto evidence=protected_file(fixture.path/"operator/terminal.json",65536);
        const auto saved=parse_json(evidence);
        require(saved["events"].size()==16 && saved["overwritten"]==5,"bounded terminal history");
        require(saved["events"][0]["reason"]=="mux_exited" &&
            saved["events"][0]["children"][0]["fault"]["code"]==111,"first terminal cause lost");
        require(evidence.find("synthetic-secret-never-log")==std::string::npos,"terminal leaked unknown child fields");
        const auto metrics=parse_json(protected_file(fixture.path/"operator/metrics.json",65536));
        require(metrics["samples"][0]["server_failure"]["reason"]=="mux_exited","terminal snapshot not saved before cleanup");
    }
    auto repair_directory = fixture.path / "repair";
    fs::create_directories(repair_directory / "client");
    char repair_pool[] = "3";
    char* repair_args[]{exe, flag, const_cast<char*>(repair_directory.c_str()), internet, pool, repair_pool};
    auto repair_options = options(6, repair_args);
    atomic_write(repair_directory / "client" / "wgtw_runtime",
                 "#!/bin/sh\nwhile IFS= read line; do\n"
                 "  [ \"$line\" = stop ] && { printf 'closed drained=1\\n'; exit 0; }\n"
                 "done\n");
    require(chmod((repair_directory / "client" / "wgtw_runtime").c_str(), 0700) == 0,
            "replacement fixture setup failed");
    Operator repair_operator(repair_options);
    repair_operator.wg_started_ = true;
    repair_operator.launched_ = repair_options.lanes;
    repair_operator.processes_.emplace("mux", Process{std::make_unique<Child>(Args{"/bin/cat"}, repair_directory), {}});
    for (int i = 0; i < repair_options.lanes; ++i) {
        repair_operator.lanes_[i].config = repair_directory / ("lane-" + std::to_string(i) + ".cfg");
        repair_operator.processes_.emplace(
            lane_name(i), Process{std::make_unique<Child>(
                Args{i == 0 ? "/usr/bin/false" : "/bin/cat"}, repair_directory), {}});
    }
    std::this_thread::sleep_for(50ms);
    repair_operator.check_processes(Clock::now());
    require(repair_operator.lanes_[0].disabled && !repair_operator.lanes_[1].disabled &&
            !repair_operator.lanes_[2].disabled, "failed lane did not isolate healthy lanes");
    repair_operator.check_processes(Clock::now() + 3s);
    require(repair_operator.processes_.at("client").child->code() == std::nullopt &&
            !repair_operator.lanes_[0].disabled && repair_operator.lanes_[0].repair_attempts == 1 &&
            !repair_operator.lanes_[1].disabled && !repair_operator.lanes_[2].disabled,
            "failed lane replacement fixture did not repair one slot");
    repair_operator.processes_.at("client").child->signal_child(SIGKILL);
    repair_operator.lanes_[0].disabled = true;
    repair_operator.lanes_[0].next_repair = Clock::now();
    std::this_thread::sleep_for(50ms);
    repair_operator.check_processes(Clock::now() + 3s);
    require(repair_operator.lanes_[0].repair_attempts == 2 &&
            repair_operator.processes_.at("client").child->code() == std::nullopt,
            "replacement repair bound fixture failed to allow its final retry");
    repair_operator.processes_.at("client").child->signal_child(SIGKILL);
    repair_operator.lanes_[0].disabled = true;
    repair_operator.lanes_[0].next_repair = Clock::now();
    std::this_thread::sleep_for(50ms);
    repair_operator.check_processes(Clock::now() + 3s);
    require(repair_operator.lanes_[0].repair_attempts == 2 &&
            repair_operator.processes_.at("client").child->code() != std::nullopt,
            "replacement repair bound was exceeded");
    // Integrated client candidate: option parsing, record routing and the
    // stop/repair lifecycle run without administrator activation and without
    // any mux process.
    char integrated_flag[] = "--integrated-client";
    char* integrated_args[]{exe, flag, dir, internet, pool, repair_pool, integrated_flag};
    require(options(7, integrated_args).integrated_client &&
            options(7, integrated_args).lanes == 3, "integrated client option fixture failed");
    auto integrated_directory = fixture.path / "integrated";
    fs::create_directories(integrated_directory / "client");
    atomic_write(integrated_directory / "client" / "wgtw_shared_runtime",
                 "#!/bin/sh\nexit 0\n");
    require(chmod((integrated_directory / "client" / "wgtw_shared_runtime").c_str(), 0700) == 0,
            "integrated fixture staging failed");
    char* integrated_operator_args[]{exe, flag, const_cast<char*>(integrated_directory.c_str()),
                                     internet, pool, repair_pool, integrated_flag};
    const auto staged_options = options(7, integrated_operator_args);
    Operator integrated_operator(staged_options);
    integrated_operator.wg_started_ = true;
    integrated_operator.launched_ = staged_options.lanes;
    for (int i = 0; i < staged_options.lanes; ++i) {
        integrated_operator.lanes_[i].config = integrated_directory / ("lane-" + std::to_string(i) + ".cfg");
        integrated_operator.lanes_[i].ready = true;
    }
    integrated_operator.processes_.emplace("client_shared", Process{std::make_unique<Child>(
        Args{"/bin/cat"}, integrated_directory), {}});
    // The embedded plane's global status record is consumed through the shared
    // process; the parsed JSON lands in the same client_mux sample slot.
    integrated_operator.handle_line("client_shared",
        "mux_status {\"active\":[39203,39204],\"pace\":{\"bytes_per_second\":0}}");
    require(integrated_operator.mux_.at("pace").at("bytes_per_second") == 0,
            "integrated mux_status record was not routed through the shared process");
    integrated_operator.closing_=true;
    integrated_operator.handle_line("client_shared", "mux_status {\"active\":[]}");
    require(integrated_operator.mux_.at("pace").at("bytes_per_second") == 0,
            "late integrated mux status changed the closing operator");
    integrated_operator.closing_=false;
    // Lane records keep the lane_ contract through the same router.
    integrated_operator.handle_line("client_shared", "lane_media_ready index=1");
    require(integrated_operator.lanes_[1].ready, "integrated lane record was not routed");
    bool invalid_record = false;
    try { integrated_operator.handle_line("client_shared", "not_a_record index=0"); }
    catch (const Error&) { invalid_record = true; }
    require(invalid_record, "integrated record router accepted an invalid line");
    // Explicit mux admission remains gated by WG startup in the operator.
    integrated_operator.wg_started_=false;
    integrated_operator.runtime_line(0,"media_ready");
    integrated_operator.wg_started_=true;
    // Disabling one lane sends mux_down before stop_lane through the shared
    // control pipe; repair waits for a fresh media_ready before mux_up.
    integrated_operator.disable(1);
    require(integrated_operator.lanes_[1].disabled && !integrated_operator.lanes_[0].disabled &&
            !integrated_operator.lanes_[2].disabled,
            "integrated disable did not isolate its lane");
    require(integrated_operator.processes_.find("mux") == integrated_operator.processes_.end(),
            "integrated mode spawned a mux process");
    std::this_thread::sleep_for(50ms);
    integrated_operator.check_processes(Clock::now() + 3s);
    require(integrated_operator.lanes_[1].repair_attempts == 1 && !integrated_operator.lanes_[1].disabled,
            "integrated shared-process repair was not scheduled");
    integrated_operator.runtime_line(1,"media_ready");
    std::string integrated_commands;
    const auto commands_deadline=Clock::now()+2s;
    do {
        integrated_operator.processes_.at("client_shared").child->read_output(
            [&](std::string_view chunk) { integrated_commands.append(chunk); });
        if (std::count(integrated_commands.begin(),integrated_commands.end(),'\n')>=5)
            break;
        std::this_thread::sleep_for(10ms);
    } while(Clock::now()<commands_deadline);
    require(integrated_commands=="mux_up 1\nmux_down 1\nstop_lane 1\nrepair 1\nmux_up 1\n",
            "integrated operator admission/WG-start/repair command ordering changed");
    integrated_operator.processes_.at("client_shared").child->signal_child(SIGKILL);
    std::cout << "native operator process fixture passed\n";
}
} // namespace

int main(int argc, char** argv) {
    umask(0077);
#ifdef WGTW_SHARED_RECORD_FIXTURE
    try {
        require(argc==2,"expected protected fixture directory");
        shared_record_fixture(argv[1]);
        std::cout<<"shared control failure records accepted\n";
        return 0;
    } catch(const Error& error) {
        std::cerr<<error.what()<<'\n';
        return 1;
    }
#endif
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_stop);
    signal(SIGINT, on_stop);
    signal(SIGHUP, on_stop);
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--help") {
            std::cout << "Usage: wgtw_mac_operator --operator-dir DIR [--check | --internet-ipv4] "
                         "[--parallel | --pool [3-29] | --experimental-30 | --experimental-40 | --experimental-60] "
                         "[--integrated-client] [--paced-uplink] [--metrics-interval 1..30] [--fresh-credentials] [--no-periodic-os-probes] [--use-helper[=SOCKET]] [--direct-ipv4 IP/CIDR] [--duration SECONDS]\n";
            return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--self-test") {
            process_fixture();
            return 0;
        }
        if (argc >= 2 && std::string_view(argv[1]) == "--os-probe") {
            require(argc == 4 || argc == 5, "invalid OS probe arguments");
            std::string_view stage = "setup";
            try {
                probe_os(argv[2], argv[3], argc == 5 ? ipv4(argv[4]) : "", stage);
                return 0;
            } catch (...) {
                std::cout << "os_probe_failed stage=" << stage << '\n' << std::flush;
                return 1;
            }
        }
        Operator session(options(argc, argv));
        bool ok = false;
        try {
            session.run();
            ok = true;
        } catch (const Error& error) {
            try { session.note_operator_failure(); } catch(...) {}
            session.say(std::string("Connection stopped: ") + error.what());
        } catch (...) {
            try { session.note_operator_failure(); } catch(...) {}
            session.say("Connection stopped: operator lifecycle failed");
        }
        return session.close() && ok ? 0 : 1;
    } catch (const Error& error) {
        std::cerr << "WGTW: " << error.what() << '\n';
    } catch (...) {
        std::cerr << "WGTW: operator setup failed\n";
    }
    return 1;
}
