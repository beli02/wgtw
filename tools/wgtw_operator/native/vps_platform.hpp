#pragma once

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>
#include <sys/types.h>

namespace wgtw::vps {

using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
using Args = std::vector<std::string>;
using Path = std::filesystem::path;

inline const Path base = "/opt/wgtw";
inline const Path run = "/run/wgtw";
inline constexpr char interface_name[] = "wgtw";
inline constexpr char wg_unit[] = "wgtw-wireguard.service";
inline constexpr char session_unit[] = "wgtw-session.service";
inline constexpr char probe_unit[] = "wgtw-probe.service";
inline constexpr char nft[] = "/usr/sbin/nft";
inline constexpr char ip[] = "/usr/sbin/ip";
inline constexpr char wg[] = "/usr/bin/wg";
inline constexpr char systemctl[] = "/usr/bin/systemctl";
inline constexpr int max_lanes = 60;
inline constexpr std::size_t max_status_bytes = 131072;

struct Account {
    uid_t uid;
    gid_t gid;
};

struct Endpoint {
    std::string address;
    int port;
    bool operator==(const Endpoint&) const = default;
};

class Fd {
public:
    explicit Fd(int value = -1) noexcept : value_(value) {}
    ~Fd();
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept;
    Fd& operator=(Fd&& other) noexcept;
    [[nodiscard]] int get() const noexcept { return value_; }
    void reset(int value = -1) noexcept;

private:
    int value_;
};

class Child {
public:
    explicit Child(const Args&, std::optional<Account> = {});
    ~Child();
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;

    [[nodiscard]] int input_fd() const { return input_.get(); }
    [[nodiscard]] int output_fd() const { return output_.get(); }
    [[nodiscard]] bool exited();
    [[nodiscard]] int status() const { return status_; }
    [[nodiscard]] int termination_signal() const { return termination_signal_; }
    void signal(int sig) const noexcept;
    bool send(std::string_view);
    std::size_t write_input(std::string_view);
    void close_input() { input_.reset(); }
    std::string read_output();

private:
    Fd input_;
    Fd output_;
    pid_t pid_ = -1;
    int status_ = -1;
    int termination_signal_ = 0;
};

[[nodiscard]] std::string command(const Args&, std::string_view input = {},
                                  std::chrono::seconds timeout = std::chrono::seconds(20));
[[nodiscard]] bool succeeds(const Args&);
[[nodiscard]] Account transport_account();
[[nodiscard]] Json read_json(const Path&, std::size_t cap = 8192);
void atomic_json(const Path&, const Json&);
void exclusive_file(const Path&, std::string_view, Account);
[[nodiscard]] std::string session_id(const Json&);
[[nodiscard]] std::string new_session_id();
[[nodiscard]] long long number(std::string_view);
[[nodiscard]] std::string trim(std::string_view);
[[nodiscard]] Json profile();
[[nodiscard]] std::vector<Endpoint> session_endpoints(const Json&);
[[nodiscard]] Args input_chain();
void delete_tag(const std::string&);
void delete_tags(const Args&);
[[nodiscard]] std::string media_tag(const std::string&, std::size_t lane);
[[nodiscard]] int local_port(std::size_t lane);
void remove_exit();
void cleanup();
void supervise();
void probe(const std::string&);
void ensure_runtime();

} // namespace wgtw::vps
