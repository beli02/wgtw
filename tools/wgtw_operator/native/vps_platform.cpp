#include "failure_diagnostics.hpp"
#include "vps_platform.hpp"
#include "../../wgtw_runtime/protected_file.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <cstdint>
#include <limits.h>
#include <stdexcept>
#include <utility>

#include <arpa/inet.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace wgtw::vps {
namespace {
using namespace std::chrono_literals;
constexpr std::size_t command_output_limit = 4 * 1024 * 1024;

void checked(int result, const char* reason)
{
    if (result < 0)
        throw std::runtime_error(reason);
}

std::array<Fd, 2> pipe_pair()
{
    int descriptors[2];
    checked(::pipe(descriptors), "pipe_failed");
    std::array<Fd, 2> result { Fd(descriptors[0]), Fd(descriptors[1]) };
    for (auto& fd : result) {
        if (fd.get() <= STDERR_FILENO) {
            const int duplicate = ::fcntl(fd.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
            checked(duplicate, "fcntl_failed");
            fd.reset(duplicate);
        } else {
            checked(::fcntl(fd.get(), F_SETFD, FD_CLOEXEC), "fcntl_failed");
        }
    }
    return result;
}

void nonblocking(const Fd& fd)
{
    const int flags = ::fcntl(fd.get(), F_GETFL);
    checked(flags, "fcntl_failed");
    checked(::fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK), "fcntl_failed");
}

void write_all(int fd, std::string_view data)
{
    while (!data.empty()) {
        const auto n = ::write(fd, data.data(), data.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            throw std::runtime_error("file_write_failed");
        data.remove_prefix(static_cast<std::size_t>(n));
    }
}

std::pair<bool, std::string> run_command(const Args& args, std::string_view input,
                                        std::chrono::seconds timeout)
{
    Child child(args);
    std::string output;
    const auto deadline = Clock::now() + timeout;
    while (Clock::now() < deadline) {
        if (!input.empty())
            input.remove_prefix(child.write_input(input));
        if (input.empty())
            child.close_input();
        output += child.read_output();
        if (output.size() > command_output_limit)
            throw std::runtime_error("platform_output_limit");
        if (child.exited() && child.output_fd() < 0)
            return {child.status() == 0, std::move(output)};
        pollfd descriptors[] = {{child.output_fd(),POLLIN,0},{child.input_fd(),POLLOUT,0}};
        const auto result = ::poll(descriptors, 2, 30);
        if (result < 0 && errno != EINTR)
            throw std::runtime_error("platform_poll_failed");
    }
    throw std::runtime_error("platform_timeout");
}

std::uint32_t ipv4(std::string_view value)
{
    in_addr address {};
    const std::string text(value);
    if (text.find('\0') != text.npos || ::inet_pton(AF_INET, text.c_str(), &address) != 1)
        throw std::invalid_argument("invalid_ipv4");
    return ntohl(address.s_addr);
}

bool private_ipv4(std::uint32_t address)
{
    return (address & 0xff000000u) == 0x0a000000u ||
           (address & 0xfff00000u) == 0xac100000u ||
           (address & 0xffff0000u) == 0xc0a80000u;
}

Endpoint endpoint(const Json& address, const Json& port)
{
    if (!address.is_string() || !port.is_number_integer())
        throw std::invalid_argument("invalid_relay_endpoint");
    const auto text = address.get<std::string>();
    const auto address_number = ipv4(text);
    const auto port_number = port.get<long long>();
    if ((address_number >> 24) == 0 || (address_number >> 24) >= 224 ||
        port_number < 1024 || port_number > 65535)
        throw std::invalid_argument("invalid_relay_endpoint");
    return {text, static_cast<int>(port_number)};
}

void require_public_key(const Json& value)
{
    const auto text = value.get<std::string>();
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (text.size() != 44 || text.back() != '=' ||
        text.substr(0, 43).find_first_not_of(alphabet) != text.npos ||
        alphabet.find(text[42]) % 4 != 0 ||
        text.substr(0, 43).find_first_not_of('A') == text.npos)
        throw std::invalid_argument("invalid_public_key");
}

} // namespace

Fd::~Fd() { reset(); }
Fd::Fd(Fd&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
Fd& Fd::operator=(Fd&& other) noexcept
{
    if (this != &other)
        reset(std::exchange(other.value_, -1));
    return *this;
}
void Fd::reset(int value) noexcept
{
    if (value_ >= 0)
        ::close(value_);
    value_ = value;
}

Child::Child(const Args& args, std::optional<Account> account)
{
    if (args.empty() || args.front().empty() || args.front().front() != '/')
        throw std::invalid_argument("absolute_program_required");
    auto in = pipe_pair();
    auto out = pipe_pair();
    nonblocking(in[1]);
    nonblocking(out[0]);
    const Fd errors(::open("/dev/null", O_WRONLY | O_CLOEXEC));
    checked(errors.get(), "dev_null_failed");
    std::vector<char*> argv;
    for (const auto& arg : args)
        argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    pid_ = ::fork();
    checked(pid_, "fork_failed");
    if (!pid_) {
        if (::dup2(in[0].get(), STDIN_FILENO) < 0 ||
            ::dup2(out[1].get(), STDOUT_FILENO) < 0 ||
            ::dup2(account ? out[1].get() : errors.get(), STDERR_FILENO) < 0)
            _exit(126);
        if (account && (::setgroups(0, nullptr) != 0 || ::setgid(account->gid) != 0 ||
                        ::setuid(account->uid) != 0))
            _exit(126);
        ::umask(0077);
        const char* environment[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", nullptr};
        ::execve(argv[0], argv.data(), const_cast<char* const*>(environment));
        _exit(127);
    }
    input_ = std::move(in[1]);
    output_ = std::move(out[0]);
}

Child::~Child()
{
    if (pid_ < 0)
        return;
    signal(SIGKILL);
    while (::waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
}

bool Child::exited()
{
    if (pid_ < 0)
        return true;
    int result = 0;
    const auto finished = ::waitpid(pid_, &result, WNOHANG);
    if (finished < 0 && errno == EINTR)
        return false;
    if (!finished)
        return false;
    checked(finished, "waitpid_failed");
    pid_ = -1;
    const auto exit=diagnostics::Exit::decode(result);
    status_=exit.code; termination_signal_=exit.signal;
    input_.reset();
    return true;
}

void Child::signal(int sig) const noexcept
{
    if (pid_ > 0)
        ::kill(pid_, sig);
}

bool Child::send(std::string_view data)
{
    if (input_.get() < 0 || data.size() > PIPE_BUF)
        return false;
    for (;;) {
        const auto n = ::write(input_.get(), data.data(), data.size());
        if (n < 0 && errno == EINTR)
            continue;
        return n >= 0 && static_cast<std::size_t>(n) == data.size();
    }
}

std::size_t Child::write_input(std::string_view data)
{
    for (;;) {
        const auto n = ::write(input_.get(), data.data(), data.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0;
        checked(static_cast<int>(n), "platform_input_failed");
        return static_cast<std::size_t>(n);
    }
}

std::string Child::read_output()
{
    if (output_.get() < 0)
        return {};
    std::array<char, 4096> data {};
    const auto n = ::read(output_.get(), data.data(), data.size());
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return {};
    if (n == 0)
        output_.reset();
    checked(static_cast<int>(n), "child_read_failed");
    return {data.data(), static_cast<std::size_t>(n)};
}

std::string command(const Args& args, std::string_view input, std::chrono::seconds timeout)
{
    auto [ok, output] = run_command(args, input, timeout);
    if (!ok)
        throw std::runtime_error("platform_command_failed");
    return output;
}

bool succeeds(const Args& args) { return run_command(args, {}, 20s).first; }

Account transport_account()
{
    const auto* account = ::getpwnam("wgtw");
    if (!account || !account->pw_uid || !account->pw_gid)
        throw std::runtime_error("unprivileged_transport_account_required");
    return {account->pw_uid, account->pw_gid};
}

Json read_json(const Path& path, std::size_t cap)
{
    const auto file = runtime::read_private_file(path.string(), cap);
    if (file.error != runtime::FileError::none)
        throw std::runtime_error("protected_json_required");
    auto value = Json::parse(file.data);
    if (!value.is_object())
        throw std::invalid_argument("json_object_required");
    return value;
}

std::string new_session_id()
{
    std::array<unsigned char, 16> data {};
    const Fd random(::open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    checked(random.get(), "random_open_failed");
    std::size_t read = 0;
    while (read < data.size()) {
        const auto count = ::read(random.get(), data.data() + read, data.size() - read);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            throw std::runtime_error("random_read_failed");
        read += static_cast<std::size_t>(count);
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string id;
    for (auto value : data) {
        id.push_back(hex[value >> 4]);
        id.push_back(hex[value & 15]);
    }
    return id;
}

void atomic_json(const Path& path, const Json& value)
{
    const auto temp = path.string() + "." + new_session_id();
    const Fd fd(::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    checked(fd.get(), "atomic_open_failed");
    try {
        write_all(fd.get(), value.dump() + "\n");
        checked(::fsync(fd.get()), "atomic_fsync_failed");
        checked(::rename(temp.c_str(), path.c_str()), "atomic_rename_failed");
    } catch (...) {
        ::unlink(temp.c_str());
        throw;
    }
}

void exclusive_file(const Path& path, std::string_view contents, Account account)
{
    const Fd fd(::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    checked(fd.get(), "config_create_failed");
    try {
        write_all(fd.get(), contents);
        checked(::fchown(fd.get(), account.uid, account.gid), "config_chown_failed");
    } catch (...) {
        ::unlink(path.c_str());
        throw;
    }
}

std::string session_id(const Json& value)
{
    const auto id = value.get<std::string>();
    if (id.size() != 32 || id.find_first_not_of("0123456789abcdef") != id.npos)
        throw std::invalid_argument("invalid_session_id");
    return id;
}

long long number(std::string_view text)
{
    long long value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size())
        throw std::invalid_argument("invalid_integer");
    return value;
}

std::string trim(std::string_view text)
{
    const auto first = text.find_first_not_of(" \r\n\t");
    if (first == text.npos)
        return {};
    return std::string(text.substr(first, text.find_last_not_of(" \r\n\t") - first + 1));
}

Json profile()
{
    auto value = read_json(base/"control/profile.json");
    const auto& network = value.at("network");
    constexpr std::pair<const char*, int> fields[] = {
        {"mtu", 1120}, {"client_bind_port", 39201}, {"client_wg_port", 39202},
        {"server_bind_port", 39211}, {"server_wg_port", 39212},
        {"server_media_port", 56671}, {"probe_port", 7081},
    };
    for (const auto& [name, expected] : fields) {
        if (network.at(name) != expected)
            throw std::invalid_argument("invalid_fixed_ports_or_mtu");
    }
    const auto client = ipv4(network.at("client_ip").get<std::string>());
    const auto server = ipv4(network.at("server_ip").get<std::string>());
    if (client == server || !private_ipv4(client) || !private_ipv4(server) ||
        (client & ~3u) != (server & ~3u))
        throw std::invalid_argument("invalid_test_addresses");
    require_public_key(value.at("client_public_key"));
    require_public_key(value.at("server_public_key"));
    const auto pin = value.at("client_transport_pin").get<std::string>();
    if (pin.size() != 64 || pin.find_first_not_of("0123456789abcdefABCDEF") != pin.npos)
        throw std::invalid_argument("invalid_transport_pin");
    return value;
}

std::vector<Endpoint> session_endpoints(const Json& selected)
{
    std::vector<Endpoint> endpoints {endpoint(selected.at("address"), selected.at("port"))};
    auto append = [&](const Json& address, const Json& port) {
        auto next = endpoint(address, port);
        if (std::find(endpoints.begin(), endpoints.end(), next) != endpoints.end())
            throw std::invalid_argument("duplicate_relay_endpoint");
        endpoints.push_back(std::move(next));
    };
    const bool second = selected.contains("address2"), second_port = selected.contains("port2");
    if (selected.contains("pool")) {
        const auto& pool = selected.at("pool");
        if (second || second_port || !pool.is_array() || pool.size() < 2 || pool.size() >= max_lanes)
            throw std::invalid_argument("invalid_pool");
        for (const auto& pair : pool) {
            if (!pair.is_array() || pair.size() != 2)
                throw std::invalid_argument("invalid_pool_endpoint");
            append(pair[0], pair[1]);
        }
    } else if (second || second_port) {
        if (!second || !second_port)
            throw std::invalid_argument("incomplete_second_relay_endpoint");
        append(selected.at("address2"), selected.at("port2"));
    }
    return endpoints;
}

Args input_chain()
{
    const auto rules = Json::parse(command({nft,"-j","list","ruleset"}));
    Args anchor;
    for (const auto& entry : rules.at("nftables")) {
        if (!entry.contains("chain"))
            continue;
        const auto& chain = entry.at("chain");
        const auto family = chain.value("family", std::string());
        if (chain.value("hook", std::string()) != "input" || (family != "ip" && family != "inet") ||
            chain.value("table", std::string()) == "wgtw")
            continue;
        if (!anchor.empty())
            throw std::invalid_argument("input_chain_topology_requires_review");
        anchor = {family, chain.at("table").get<std::string>(), chain.at("name").get<std::string>()};
    }
    if (anchor.empty())
        throw std::invalid_argument("input_chain_topology_requires_review");
    return anchor;
}

void delete_tags(const Args& tags)
{
    if (tags.empty())
        return;
    const auto rules = Json::parse(command({nft,"-j","-a","list","ruleset"}, {}, 3s));
    auto deletions = Json::array();
    Args found;
    for (const auto& entry : rules.at("nftables")) {
        if (!entry.contains("rule"))
            continue;
        const auto& rule = entry.at("rule");
        const auto comment = rule.value("comment", std::string());
        if (std::find(tags.begin(),tags.end(),comment) == tags.end())
            continue;
        if (std::find(found.begin(),found.end(),comment) != found.end())
            throw std::invalid_argument("ambiguous_owned_rule");
        found.push_back(comment);
        Json handle {{"family",rule.at("family")},{"table",rule.at("table")},
                     {"chain",rule.at("chain")},{"handle",rule.at("handle")}};
        deletions.push_back({{"delete",{{"rule",std::move(handle)}}}});
    }
    if (!deletions.empty())
        (void)command({nft,"-j","-f","-"},Json{{"nftables",deletions}}.dump(),3s);
}

void delete_tag(const std::string& tag)
{
    delete_tags({tag});
}

std::string media_tag(const std::string& id, std::size_t lane)
{
    return "wgtw-media-" + id + (lane ? "-" + std::to_string(lane + 1) : "");
}

int local_port(std::size_t lane)
{
    return static_cast<int>(lane) + (lane < 2 ? 39213 : 39400);
}

void ensure_runtime()
{
    if (::mkdir(run.c_str(), 0711) != 0 && errno != EEXIST)
        throw std::runtime_error("runtime_create_failed");
    struct stat info {};
    checked(::lstat(run.c_str(), &info), "runtime_stat_failed");
    if (!S_ISDIR(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0022))
        throw std::invalid_argument("root_runtime_directory_required");
    // The controller uses umask 0077; restore traversal for the unprivileged
    // transport without making the directory contents readable or writable.
    checked(::chmod(run.c_str(), 0711), "runtime_mode_failed");
    const auto account = transport_account();
    const auto app = run/"app";
    const bool fresh = ::mkdir(app.c_str(), 0700) == 0;
    if (!fresh && errno != EEXIST)
        throw std::runtime_error("app_create_failed");
    const Fd fd(::open(app.c_str(), O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC));
    checked(fd.get(), "app_open_failed");
    checked(::fstat(fd.get(), &info), "app_stat_failed");
    if (!fresh && info.st_uid != account.uid)
        throw std::invalid_argument("owned_app_directory_required");
    if (fresh)
        checked(::fchown(fd.get(), account.uid, account.gid), "app_chown_failed");
    checked(::fchmod(fd.get(), 0700), "app_chmod_failed");
}

} // namespace wgtw::vps
