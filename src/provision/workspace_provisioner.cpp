#include "workspace_provisioner.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <nlohmann/json.hpp>
#include <set>
#include <utility>

namespace wgtw::provision {
namespace {
    using Json = nlohmann::json;
    struct InvalidJson { };

    // HTTPS targets are pinned in the transport. The grant must name the
    // expected call service even though the request never follows its URL.
    constexpr std::string_view ok_api_server = "https://calls.okcdn.ru";
    // Public web-client protocol constants (see the header's reference note).
    constexpr std::string_view wim_key = "ic1zmlWFTdkiTnkL";
    constexpr std::string_view calls_key = "CIAPPDKGDIHBABABA";
    constexpr std::string_view assert_caps =
        "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000,"
        "0946135b4c7f11d18222444553540000,0946135E4C7F11D18222444553540000,"
        "AABC2A1AF270424598B36993C6231952,1f99494e76cbc880215d6aeab8e42268,"
        "A20C362CD4944B6EA3D1E77642201FD8,B5ED3E51C7AC4137B5926BC686E7A60D,"
        "094613504c7f11d18222444553540000,094613514c7f11d18222444553540000,"
        "094613564c7f11d18222444553540000,094613503c7f11d18222444553540000";
    constexpr std::string_view interest_caps =
        "8eec67ce70d041009409a7c1602a5c84,094613504c7f11d18222444553540000,"
        "094613514c7f11d18222444553540000,094613564c7f11d18222444553540000";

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
    // Same bounded parse policy as the VK core: size cap, depth cap, key
    // budget and per-object duplicate-key rejection.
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
    std::optional<int> status_code(const Json* value)
    {
        std::int64_t code = 0;
        if (!integer(value, code) || code < 0 || code > std::numeric_limits<int>::max())
            return {};
        return static_cast<int>(code);
    }
    // The references report captcha challenges as error_code 14, optionally
    // nested; WGTW reports the challenge as a sanitized staged failure and
    // never solves or retries one.
    // WorkSpace error taxonomy: top-level error_code carries the call
    // service status where ZERO means success (the references check
    // ErrorCode != 0); challenges are error_code 14, optionally nested.
    std::optional<Failure> provider_error(const Json& j, Stage stage)
    {
        const auto* err = member(j, "error");
        const auto* code = err ? member(*err, "error_code") : member(j, "error_code");
        if (!err && !code)
            return {};
        const auto status = status_code(code);
        if (!status)
            return Failure { Error::malformed_response, stage, 0 };
        if (*status == 0)
            return {};
        const bool captcha = *status == 14 || (err && member(*err, "captcha_sid"));
        return Failure { captcha ? Error::captcha_required : Error::provider_rejected, stage, *status };
    }
}

WorkspaceProvisioner::WorkspaceProvisioner(std::string_view invite, Identity identity,
                                           Clock::time_point now, std::chrono::milliseconds budget)
    : deadline_(now),
      identity_(std::move(identity))
{
    if (!is_workspace_invite(invite) || !uuid(identity_.device_id) || !uuid(identity_.login_device_id) ||
        budget <= std::chrono::milliseconds(0) || budget > std::chrono::seconds(60) ||
        now > Clock::time_point::max() - budget) {
        fail(Error::invalid_input);
        return;
    }
    deadline_ = now + budget;
    // The join code is the URL part after the fixed /join/ prefix.
    constexpr std::string_view prefix = "https://calls.myteam.mail.ru/join/";
    invite_code_ = std::string(invite.substr(prefix.size()));
    // The references strip the uuid dashes for the WorkSpace device identity.
    for (const char c : identity_.device_id)
        if (c != '-')
            device_ += c;
}

void WorkspaceProvisioner::clear_intermediates() noexcept
{
    invite_code_.clear();
    guest_token_.clear();
    guest_sn_.clear();
    guest_session_.clear();
    guest_session_key_.clear();
    device_.clear();
    guest_ts_ = 0;
    identity_.device_id.clear();
    identity_.login_device_id.clear();
}
void WorkspaceProvisioner::fail(Error error, int code) noexcept
{
    if (stage_ == Stage::failed || stage_ == Stage::complete)
        return;
    failure_ = { error, stage_, code };
    stage_ = Stage::failed;
    awaiting_ = false;
    credentials_.reset();
    clear_intermediates();
}
void WorkspaceProvisioner::abort(Error e) noexcept { fail(e == Error::none ? Error::cancelled : e); }
bool WorkspaceProvisioner::expired(Clock::time_point now)
{
    if (stage_ == Stage::failed || stage_ == Stage::complete)
        return false;
    if (now >= deadline_ || (awaiting_ && now >= request_deadline_)) {
        fail(Error::timeout);
        return true;
    }
    return false;
}
// Fresh invitation-scoped request identifiers in uuid format. The references
// generate random uuids; this class stays pure, so the identifier is derived
// per stage from the session device identity.
std::string WorkspaceProvisioner::request_id() const
{
    std::string id = identity_.device_id;
    if (id.size() > 1)
        id[1] = static_cast<char>('a' + (static_cast<int>(stage_) % 6));
    return id;
}

std::optional<Request> WorkspaceProvisioner::request(Clock::time_point now)
{
    if (expired(now) || awaiting_ || stage_ == Stage::failed || stage_ == Stage::complete)
        return {};
    std::string body;
    const char* content_type = "application/x-www-form-urlencoded";
    switch (stage_) {
    case Stage::workspace_guest_token: {
        // Guest invitation: a session-scoped generated alias plus the join
        // scope. The name is derived from the session device identity.
        Json params = { { "name", "wgtw-" + identity_.device_id.substr(0, 8) },
                        { "scopes", Json::array({ "calls/" + invite_code_ }) } };
        Json request_json = { { "reqId", request_id() }, { "params", params } };
        content_type = "application/json";
        body = request_json.dump();
        break;
    }
    case Stage::workspace_guest_session: {
        // Start the guest session against the WorkSpace web client profile.
        Fields fields = { { "k", std::string(wim_key) },
                          { "view", "online" },
                          { "clientName", "webVKTeams" },
                          { "language", "en-US" },
                          { "sessionTimeout", "2592000" },
                          { "assertCaps", std::string(assert_caps) },
                          { "interestCaps", std::string(interest_caps) },
                          { "subscriptions", R"([{"type":"status"}])" },
                          { "events", "myInfo,presence,buddylist,typing,hiddenChat,hist,mchat,sentIM,imState,dataIM,offlineIM,userAddedToBuddyList,service,lifestream,apps,permitDeny,diff,webrtcMsg" },
                          { "includePresenceFields", "aimId,displayId,friendly,friendlyName,state,userType,statusMsg,statusTime,ssl,mute,counterEnabled,abContactName,abPhoneNumber,abPhones,official,quiet,autoAddition,largeIconId,nick,userState" },
                          { "a", guest_token_ },
                          { "ts", std::to_string(guest_ts_) },
                          { "userSn", guest_sn_ },
                          { "deviceId", device_ } };
        body = form(fields);
        break;
    }
    case Stage::workspace_call_grant: {
        Json request_json = { { "reqId", request_id() }, { "aimsid", guest_session_ } };
        content_type = "application/json";
        body = request_json.dump();
        break;
    }
    case Stage::workspace_call_login: {
        Json session = { { "auth_token", guest_token_ }, { "device_id", device_ },
                         { "version", 3 }, { "client_version", 1.1 }, { "client_type", "SDK_JS" } };
        body = form({ { "method", "auth.anonymLogin" }, { "format", "JSON" },
                      { "application_key", std::string(calls_key) },
                      { "session_data", session.dump() } });
        break;
    }
    case Stage::workspace_call_join: {
        body = form({ { "method", "vchat.joinConversationByLink" }, { "format", "JSON" },
                      { "application_key", std::string(calls_key) }, { "joinLink", invite_code_ },
                      { "session_key", guest_session_key_ }, { "anonymToken", guest_token_ },
                      { "isVideo", "false" }, { "protocolVersion", "6" },
                      { "capabilities", "253F" } });
        break;
    }
    default:
        return {};
    }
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
    return Request { stage_, std::move(body), request_deadline_, content_type };
}

bool WorkspaceProvisioner::accept(Stage stage, int http_status, std::string_view body, Clock::time_point now)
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
    bool valid = false;
    switch (stage_) {
    case Stage::workspace_guest_token: {
        const auto* status_block = member(*j, "status");
        const auto code = status_code(status_block ? member(*status_block, "code") : nullptr);
        const auto* results = member(*j, "results");
        if (code && *code != 20000) {
            fail(Error::provider_rejected, *code);
            return false;
        }
        valid = code == 20000 && results &&
                text(member(*results, "token"), guest_token_) &&
                text(member(*results, "sn"), guest_sn_) &&
                integer(member(*results, "ts"), guest_ts_) && guest_ts_ > 0;
        break;
    }
    case Stage::workspace_guest_session: {
        const auto* response = member(*j, "response");
        const auto code = status_code(response ? member(*response, "statusCode") : nullptr);
        const auto* data = response ? member(*response, "data") : nullptr;
        if (code && *code != 200) {
            fail(Error::provider_rejected, *code);
            return false;
        }
        valid = code == 200 && data &&
                text(member(*data, "aimsid"), guest_session_);
        break;
    }
    case Stage::workspace_call_grant: {
        const auto* status_block = member(*j, "status");
        const auto code = status_code(status_block ? member(*status_block, "code") : nullptr);
        const auto* results = member(*j, "results");
        if (code && *code != 20000) {
            fail(Error::provider_rejected, *code);
            return false;
        }
        valid = code == 20000 && results &&
                text(member(*results, "token"), guest_token_);
        if (valid) {
            // The grant names the call service; only the reviewed destination
            // is acceptable, with no userinfo component.
            std::string api_server;
            valid = text(member(*results, "apiServer"), api_server, 256) &&
                    (api_server == ok_api_server || api_server == std::string(ok_api_server) + "/");
            if (!valid)
                fail(Error::invalid_relay);
        }
        break;
    }
    case Stage::workspace_call_login: {
        valid = text(member(*j, "session_key"), guest_session_key_);
        break;
    }
    case Stage::workspace_call_join: {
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
            // UDP selection like the reference turnCredentials: non-UDP
            // entries are skipped, and an endpoint set without UDP support
            // is an unsupported relay for this client profile.
            if (endpoint->transport != ControlTransport::udp)
                continue;
            if (std::find(result.endpoints.begin(), result.endpoints.end(), *endpoint) == result.endpoints.end())
                result.endpoints.push_back(std::move(*endpoint));
        }
        if (result.endpoints.empty()) {
            fail(Error::invalid_relay);
            return false;
        }
        credentials_ = std::move(result);
        valid = true;
        break;
    }
    default:
        break;
    }
    if (!valid && stage_ != Stage::failed) {
        fail(Error::malformed_response);
        return false;
    }
    if (stage_ == Stage::failed)
        return false;
    stage_ = static_cast<Stage>(static_cast<int>(stage_) + 1);
    if (stage_ == Stage::complete)
        clear_intermediates();
    return true;
}
} // namespace wgtw::provision
