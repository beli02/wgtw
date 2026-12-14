#include "vk_provisioner.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <limits>
#include <nlohmann/json.hpp>
#include <set>
#include <utility>

namespace wgtw::provision {
namespace {
    using Json = nlohmann::json;
    struct InvalidJson { };

    bool alnum(char c)
    {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }
    bool uuid(std::string_view s)
    {
        if (s.size() != 36)
            return false;
        for (std::size_t i = 0; i < s.size(); ++i) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (s[i] != '-')
                    return false;
            } else if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f') || (s[i] >= 'A' && s[i] <= 'F')))
                return false;
        }
        return true;
    }
    std::optional<std::string> call_id(std::string_view link)
    {
        for (auto prefix : { "https://vk.ru/call/join/", "https://vk.com/call/join/" }) {
            if (!link.starts_with(prefix))
                continue;
            auto id = link.substr(std::string_view(prefix).size());
            if (id.empty() || id.size() > 512)
                return {};
            if (!std::all_of(id.begin(), id.end(), [](char c) { return alnum(c) || c == '-' || c == '_'; }))
                return {};
            return std::string(id);
        }
        return {};
    }
    std::string encode(std::string_view s)
    {
        constexpr char hex[] = "0123456789ABCDEF";
        std::string result;
        for (unsigned char c : s) {
            if (alnum(static_cast<char>(c)) || c == '-' || c == '_' || c == '.' || c == '~')
                result += static_cast<char>(c);
            else {
                result += '%';
                result += hex[c >> 4];
                result += hex[c & 15];
            }
        }
        return result;
    }
    using Fields = std::vector<std::pair<std::string, std::string>>;
    std::string form(const Fields& fields)
    {
        std::string result;
        for (const auto& [key, value] : fields) {
            if (!result.empty())
                result += '&';
            result += encode(key);
            result += '=';
            result += encode(value);
        }
        return result;
    }
    std::optional<Json> bounded_json(std::string_view body)
    {
        if (body.empty() || body.size() > response_cap)
            return {};
        std::size_t events = 0;
        std::vector<std::set<std::string>> objects;
        try {
            auto callback = [&](int depth, Json::parse_event_t event, Json& value) {
                if (depth > 16 || ++events > 4096)
                    throw InvalidJson {};
                if (event == Json::parse_event_t::object_start)
                    objects.emplace_back();
                if (event == Json::parse_event_t::key && (objects.empty() || !objects.back().insert(value.get<std::string>()).second))
                    throw InvalidJson {};
                if (event == Json::parse_event_t::object_end)
                    objects.pop_back();
                return true;
            };
            auto value = Json::parse(body, callback);
            if (!value.is_object())
                return {};
            return value;
        } catch (const Json::exception&) {
            return {};
        } catch (const InvalidJson&) {
            return {};
        }
    }
    const Json* member(const Json& j, const char* key)
    {
        if (!j.is_object())
            return nullptr;
        auto it = j.find(key);
        return it == j.end() ? nullptr : &*it;
    }
    bool text(const Json* j, std::string& output, std::size_t cap = 8192)
    {
        if (!j || !j->is_string())
            return false;
        const auto& s = j->get_ref<const std::string&>();
        if (s.empty() || s.size() > cap || !std::all_of(s.begin(), s.end(), [](unsigned char c) { return c >= 33 && c <= 126; }))
            return false;
        output = s;
        return true;
    }
    bool integer(const Json* j, std::int64_t& n)
    {
        if (!j || !j->is_number_integer())
            return false;
        if (j->is_number_unsigned() && j->get<std::uint64_t>() > static_cast<std::uint64_t>(INT64_MAX))
            return false;
        n = j->get<std::int64_t>();
        return true;
    }
    std::optional<Failure> provider_error(const Json& j, Stage stage)
    {
        const auto* err = member(j, "error");
        const auto* code = err ? member(*err, "error_code") : member(j, "error_code");
        if (!err && !code)
            return {};
        std::int64_t n = 0;
        if (!integer(code, n) || n <= 0 || n > std::numeric_limits<int>::max())
            return Failure { Error::malformed_response, stage, 0 };
        bool captcha = n == 14 || (err && member(*err, "captcha_sid"));
        return Failure { captcha ? Error::captcha_required : Error::provider_rejected, stage, static_cast<int>(n) };
    }
    bool allowed_ipv4_literal(std::string_view host)
    {
        std::array<unsigned, 4> octets {};
        for (std::size_t i = 0; i < 4; ++i) {
            auto dot = host.find('.');
            auto part = host.substr(0, dot);
            if (part.empty() || (part.size() > 1 && part[0] == '0'))
                return false;
            auto [end, ec] = std::from_chars(part.data(), part.data() + part.size(), octets[i]);
            if (ec != std::errc {} || end != part.data() + part.size() || octets[i] > 255)
                return false;
            if (i == 3) {
                if (dot != host.npos)
                    return false;
            } else {
                if (dot == host.npos)
                    return false;
                host.remove_prefix(dot + 1);
            }
        }
        const auto a = octets[0], b = octets[1];
        return a != 0 && a != 10 && a != 127 && a < 224 && !(a == 100 && b >= 64 && b <= 127) && !(a == 169 && b == 254) && !(a == 172 && b >= 16 && b <= 31) && !(a == 192 && (b == 168 || b == 0)) && !(a == 198 && (b == 18 || b == 19));
    }
    bool relay_host(std::string_view host)
    {
        if (host.empty() || host.size() > 253)
            return false;
        if (std::all_of(host.begin(), host.end(), [](char c) { return (c >= '0' && c <= '9') || c == '.'; }))
            return allowed_ipv4_literal(host);
        if (host != "okcdn.ru" && !host.ends_with(".okcdn.ru"))
            return false;
        while (!host.empty()) {
            auto dot = host.find('.');
            auto label = host.substr(0, dot);
            if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
                return false;
            if (!std::all_of(label.begin(), label.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; }))
                return false;
            if (dot == host.npos)
                break;
            host.remove_prefix(dot + 1);
            if (host.empty())
                return false;
        }
        return true;
    }
} // namespace

std::optional<RelayEndpoint> parse_relay_uri(std::string_view uri)
{
    if (uri.size() > 512)
        return {};
    bool tls = uri.starts_with("turns:");
    if (!tls && !uri.starts_with("turn:"))
        return {};
    uri.remove_prefix(tls ? 6 : 5);
    auto query = uri.find('?');
    auto authority = uri.substr(0, query);
    auto transport = tls ? ControlTransport::tls : ControlTransport::udp;
    if (query != uri.npos) {
        auto value = uri.substr(query + 1);
        if (value == "transport=tcp")
            transport = tls ? ControlTransport::tls : ControlTransport::tcp;
        else if (value != "transport=udp" || tls)
            return {};
    }
    auto colon = authority.find(':');
    auto host = authority.substr(0, colon);
    if (!relay_host(host))
        return {};
    unsigned port = tls ? 5349 : 3478;
    if (colon != authority.npos) {
        auto number = authority.substr(colon + 1);
        auto [end, ec] = std::from_chars(number.data(), number.data() + number.size(), port);
        if (ec != std::errc {} || end != number.data() + number.size() || port == 0 || port > 65535)
            return {};
    }
    return RelayEndpoint { std::string(host), static_cast<unsigned short>(port), transport };
}

VkProvisioner::VkProvisioner(std::string_view link, Identity identity, Clock::time_point now, std::chrono::milliseconds budget)
    : deadline_(now),
      identity_(std::move(identity))
{
    auto id = call_id(link);
    if (!id || !uuid(identity_.device_id) || !uuid(identity_.login_device_id) || budget <= std::chrono::milliseconds(0) || budget > std::chrono::seconds(60) || now > Clock::time_point::max() - budget) {
        fail(Error::invalid_input);
        return;
    }
    deadline_ = now + budget;
    link_id_ = std::move(*id);
}
void VkProvisioner::clear_intermediates() noexcept
{
    link_id_.clear();
    anonymous_token_.clear();
    preview_secret_.clear();
    user_id_.clear();
    call_token_.clear();
    session_key_.clear();
    identity_.device_id.clear();
    identity_.login_device_id.clear();
}
void VkProvisioner::fail(Error error, int code) noexcept
{
    if (stage_ == Stage::failed || stage_ == Stage::complete)
        return;
    failure_ = { error, stage_, code };
    stage_ = Stage::failed;
    awaiting_ = false;
    credentials_.reset();
    clear_intermediates();
}
void VkProvisioner::abort(Error e) noexcept { fail(e == Error::none ? Error::cancelled : e); }
bool VkProvisioner::expired(Clock::time_point now)
{
    if (stage_ == Stage::failed || stage_ == Stage::complete)
        return false;
    if (now >= deadline_ || (awaiting_ && now >= request_deadline_)) {
        fail(Error::timeout);
        return true;
    }
    return false;
}
std::optional<Request> VkProvisioner::request(Clock::time_point now)
{
    if (expired(now) || awaiting_ || stage_ == Stage::failed || stage_ == Stage::complete)
        return {};
    Fields fields;
    if (stage_ <= Stage::call_token) {
        // Public protocol identifiers, not operator credentials. Live acceptance
        // of this form-body/WGTW profile still needs an authorized VK check.
        fields = { { "v", "5.276" }, { "device_id", identity_.device_id }, { "lang", "en" }, { "link", "https://vk.ru/call/join/" + link_id_ } };
        if (stage_ == Stage::anonymous_token) {
            fields.emplace_back("client_id", "8093730");
            fields.emplace_back("anonymName", "WGTW");
        } else {
            fields.emplace_back("anonymous_token", anonymous_token_);
            if (stage_ == Stage::preview) {
                fields.emplace_back("extended", "1");
                fields.emplace_back("fields", "first_name,last_name,photo_200");
            } else {
                fields.emplace_back("name", "WGTW");
                fields.emplace_back("user_id", user_id_);
                fields.emplace_back("secret", preview_secret_);
            }
        }
    } else {
        fields = { { "format", "JSON" }, { "application_key", "CGMMEJLGDIHBABABA" } };
        if (stage_ == Stage::login) {
            Json session = { { "version", 2 }, { "device_id", identity_.login_device_id }, { "client_version", "1.0.1" } };
            fields.emplace_back("method", "auth.anonymLogin");
            fields.emplace_back("session_data", session.dump());
        } else {
            fields.emplace_back("method", "vchat.joinConversationByLink");
            fields.emplace_back("joinLink", link_id_);
            fields.emplace_back("isVideo", "false");
            fields.emplace_back("protocolVersion", "5");
            fields.emplace_back("anonymToken", call_token_);
            fields.emplace_back("session_key", session_key_);
        }
    }
    auto body = form(fields);
    if (body.size() > request_cap) {
        fail(Error::response_limit);
        return {};
    }
    auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline_ - now);
    if (remaining.count() <= 0) {
        fail(Error::timeout);
        return {};
    }
    awaiting_ = true;
    request_deadline_ = now + std::min(remaining, std::chrono::milliseconds(15000));
    return Request { stage_, std::move(body), request_deadline_ };
}
bool VkProvisioner::accept(Stage stage, int http_status, std::string_view body, Clock::time_point now)
{
    if (expired(now) || !awaiting_ || stage_ != stage || stage_ == Stage::failed || stage_ == Stage::complete)
        return false;
    awaiting_ = false;
    if (http_status != 200) {
        fail(Error::http, http_status >= 100 && http_status <= 599 ? http_status : 0);
        return false;
    }
    auto j = bounded_json(body);
    if (!j) {
        fail(body.size() > response_cap ? Error::response_limit : Error::malformed_response);
        return false;
    }
    if (auto failure = provider_error(*j, stage_)) {
        fail(failure->error, failure->code);
        return false;
    }
    const auto* response = member(*j, "response");
    bool valid = false;
    switch (stage_) {
    case Stage::anonymous_token:
        valid = response && text(member(*response, "token"), anonymous_token_);
        break;
    case Stage::preview: {
        std::int64_t id = 0;
        valid = response && integer(member(*response, "user_id"), id) && id != 0 && text(member(*response, "secret"), preview_secret_);
        if (valid)
            user_id_ = std::to_string(id);
        break;
    }
    case Stage::call_token:
        valid = response && text(member(*response, "token"), call_token_);
        break;
    case Stage::login:
        valid = text(member(*j, "session_key"), session_key_);
        break;
    case Stage::join: {
        const auto* turn = member(*j, "turn_server");
        if (!turn || !turn->is_object()) {
            fail(Error::join_missing_turn_server);
            return false;
        }
        const auto* urls = member(*turn, "urls");
        RelayCredentials result;
        const bool username_ok = text(member(*turn, "username"), result.username, 1024);
        const bool credential_ok = text(member(*turn, "credential"), result.password, 1024);
        const bool urls_ok = urls && urls->is_array() && !urls->empty() && urls->size() <= 8;
        if (!username_ok || !credential_ok || !urls_ok) {
            // Report field validation only. Never report provider field values.
            fail(Error::join_invalid_turn_fields,
                 (!username_ok ? 1 : 0) | (!credential_ok ? 2 : 0) | (!urls_ok ? 4 : 0));
            return false;
        }
        for (const auto& url : *urls) {
            auto endpoint = url.is_string() ? parse_relay_uri(url.get_ref<const std::string&>()) : std::nullopt;
            if (!endpoint) {
                fail(Error::invalid_relay);
                return false;
            }
            if (std::find(result.endpoints.begin(), result.endpoints.end(), *endpoint) == result.endpoints.end())
                result.endpoints.push_back(std::move(*endpoint));
        }
        credentials_ = std::move(result);
        valid = true;
        break;
    }
    default:
        break;
    }
    if (!valid) {
        fail(Error::malformed_response);
        return false;
    }
    stage_ = static_cast<Stage>(static_cast<int>(stage_) + 1);
    // The shared enum now carries the WorkSpace stages after join; the VK
    // flow's join is its terminal stage regardless of the numeric successor.
    if (stage_ == Stage::workspace_guest_token)
        stage_ = Stage::complete;
    if (stage_ == Stage::complete)
        clear_intermediates();
    return true;
}

bool is_workspace_invite(std::string_view link) noexcept
{
    // Exact WorkSpace guest URL shape; the code itself is validated by the
    // WorkSpace provisioner, this gate only classifies the invite type.
    constexpr std::string_view scheme = "https://";
    constexpr std::string_view host = "calls.myteam.mail.ru";
    constexpr std::string_view prefix = "/join/";
    if (!link.starts_with(scheme))
        return false;
    link.remove_prefix(scheme.size());
    if (link.size() <= host.size())
        return false;
    // Host compares case-insensitively, like the reference InviteCode gate.
    for (std::size_t i = 0; i < host.size(); ++i) {
        const auto a = static_cast<char>(link[i] >= 'A' && link[i] <= 'Z' ? link[i] + 32 : link[i]);
        if (a != host[i])
            return false;
    }
    link.remove_prefix(host.size());
    if (!link.starts_with(prefix))
        return false;
    link.remove_prefix(prefix.size());
    if (link.empty() || link.size() > 512)
        return false;
    return std::all_of(link.begin(), link.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    });
}
std::string_view stage_name(Stage s) noexcept
{
    switch (s) {
    case Stage::anonymous_token:
        return "anonymous_token";
    case Stage::preview:
        return "preview";
    case Stage::call_token:
        return "call_token";
    case Stage::login:
        return "login";
    case Stage::join:
        return "join";
    case Stage::workspace_guest_token:
        return "workspace_guest_token";
    case Stage::workspace_guest_session:
        return "workspace_guest_session";
    case Stage::workspace_call_grant:
        return "workspace_call_grant";
    case Stage::workspace_call_login:
        return "workspace_call_login";
    case Stage::workspace_call_join:
        return "workspace_call_join";
    case Stage::complete:
        return "complete";
    case Stage::failed:
        return "failed";
    }
    return "invalid";
}
std::string_view error_name(Error e) noexcept
{
    switch (e) {
    case Error::none:
        return "none";
    case Error::invalid_input:
        return "invalid_input";
    case Error::timeout:
        return "timeout";
    case Error::cancelled:
        return "cancelled";
    case Error::http:
        return "http";
    case Error::captcha_required:
        return "captcha_required";
    case Error::provider_rejected:
        return "provider_rejected";
    case Error::malformed_response:
        return "malformed_response";
    case Error::join_missing_turn_server:
        return "join_missing_turn_server";
    case Error::join_invalid_turn_fields:
        return "join_invalid_turn_fields";
    case Error::invalid_relay:
        return "invalid_relay";
    case Error::network:
        return "network";
    case Error::tls:
        return "tls";
    case Error::response_limit:
        return "response_limit";
    case Error::transport_configuration:
        return "transport_configuration";
    }
    return "invalid";
}
} // namespace wgtw::provision
