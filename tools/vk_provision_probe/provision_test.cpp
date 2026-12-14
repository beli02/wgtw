#include "provision/vk_provisioner.hpp"
#include <array>
#include <iostream>
#include <map>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <tuple>

using namespace wgtw::provision;
using namespace std::chrono_literals;
using Json = nlohmann::json;
#define CHECK(x)                                                                          \
    do {                                                                                  \
        if (!(x))                                                                         \
            throw std::runtime_error("check failed at line " + std::to_string(__LINE__)); \
    } while (0)

namespace {
constexpr auto link = "https://vk.ru/call/join/fixture_ABC-123";
Identity identity() { return { "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222" }; }
const std::array<std::string, 5> replies = {
    R"({"response":{"token":"anonym.+/&=?%"}})",
    R"({"response":{"user_id":-9007199254740993,"secret":"preview+/&=%"}})",
    R"({"response":{"token":"call+/&=%"}})",
    R"({"session_key":"session+/&=%"})",
    R"({"turn_server":{"username":"2147483647:fixture","credential":"fixture-pass+/=&","urls":["turn:203.0.113.42:3478?transport=udp","turn:203.0.113.42:3478?transport=tcp","turns:relay.okcdn.ru?transport=tcp","turn:203.0.113.42:3478?transport=udp"]}})"
};
int unhex(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    throw std::runtime_error("bad form hex");
}
std::string decode(std::string_view input)
{
    std::string result;
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%') {
            CHECK(i + 2 < input.size());
            result += static_cast<char>(unhex(input[i + 1]) * 16 + unhex(input[i + 2]));
            i += 2;
        } else
            result += input[i];
    }
    return result;
}
std::map<std::string, std::string> fields(std::string_view body)
{
    std::map<std::string, std::string> result;
    while (!body.empty()) {
        auto end = body.find('&');
        auto pair = body.substr(0, end);
        auto equal = pair.find('=');
        CHECK(equal != pair.npos);
        CHECK(result.emplace(decode(pair.substr(0, equal)), decode(pair.substr(equal + 1))).second);
        if (end == body.npos)
            break;
        body.remove_prefix(end + 1);
    }
    return result;
}
void advance(VkProvisioner& p, int count, Clock::time_point now)
{
    for (int i = 0; i < count; ++i) {
        auto r = p.request(now);
        CHECK(r);
        CHECK(p.accept(r->stage, 200, replies[i], now));
    }
}
void stopped(VkProvisioner& p, Error e, Clock::time_point now)
{
    CHECK(p.stage() == Stage::failed);
    CHECK(p.failure().error == e);
    CHECK(!p.credentials());
    CHECK(!p.request(now));
    auto before = p.failure();
    CHECK(!p.accept(Stage::join, 200, replies[4], now));
    p.abort(Error::network);
    CHECK(p.failure().error == before.error && p.failure().stage == before.stage && p.failure().code == before.code);
}
void happy()
{
    auto now = Clock::now();
    VkProvisioner p(link, identity(), now);
    for (int i = 0; i < 5; ++i) {
        CHECK(!p.credentials());
        auto request = p.request(now);
        CHECK(request);
        CHECK(static_cast<int>(request->stage) == i);
        CHECK(request->deadline == now + 15s);
        CHECK(!p.request(now));
        std::map<std::string, std::string> want;
        if (i < 3) {
            want = { { "v", "5.276" }, { "device_id", identity().device_id }, { "lang", "en" }, { "link", link } };
            if (i == 0) {
                want["client_id"] = "8093730";
                want["anonymName"] = "WGTW";
            } else {
                want["anonymous_token"] = "anonym.+/&=?%";
                if (i == 1) {
                    want["extended"] = "1";
                    want["fields"] = "first_name,last_name,photo_200";
                } else {
                    want["name"] = "WGTW";
                    want["user_id"] = "-9007199254740993";
                    want["secret"] = "preview+/&=%";
                }
            }
        } else {
            want = { { "format", "JSON" }, { "application_key", "CGMMEJLGDIHBABABA" } };
            if (i == 3) {
                want["method"] = "auth.anonymLogin";
                want["session_data"] = Json({ { "version", 2 }, { "device_id", identity().login_device_id }, { "client_version", "1.0.1" } }).dump();
            } else {
                want["method"] = "vchat.joinConversationByLink";
                want["joinLink"] = "fixture_ABC-123";
                want["isVideo"] = "false";
                want["protocolVersion"] = "5";
                want["anonymToken"] = "call+/&=%";
                want["session_key"] = "session+/&=%";
            }
        }
        CHECK(fields(request->form_body) == want);
        CHECK(p.accept(request->stage, 200, replies[i], now));
    }
    CHECK(p.stage() == Stage::complete && p.credentials());
    CHECK(!p.request(now));
    const auto& c = *p.credentials();
    CHECK(c.username == "2147483647:fixture" && c.password == "fixture-pass+/=&");
    CHECK(c.endpoints.size() == 3);
    CHECK(c.endpoints[0].transport == ControlTransport::udp);
    CHECK(c.endpoints[1].transport == ControlTransport::tcp);
    CHECK(c.endpoints[2].transport == ControlTransport::tls);
    CHECK(c.endpoints[2].port == 5349);
    p.abort(Error::cancelled);
    CHECK(p.stage() == Stage::complete);
    VkProvisioner canonical("https://vk.com/call/join/fixture", identity(), now);
    CHECK(fields(canonical.request(now)->form_body).at("link") == "https://vk.ru/call/join/fixture");
}
void invalid_input()
{
    auto now = Clock::now();
    for (auto bad : { "", "fixture", "http://vk.ru/call/join/x", "https://vk.ru.evil/call/join/x", "https://vk.ru@evil/call/join/x", "https://vk.ru:443/call/join/x", "https://VK.RU/call/join/x", "https://vk.ru/call/join/", "https://vk.ru/call/join/x?token=y", "https://vk.ru/call/join/x#fragment", "https://vk.ru/call/join/x/y", "https://vk.ru/call/join/../x", "https://vk.ru/call/join/x%2Fy", "https://vk.ru/call/join/x\r\n", "https://vk.ru/call/join/ x" }) {
        VkProvisioner p(bad, identity(), now);
        stopped(p, Error::invalid_input, now);
    }
    VkProvisioner long_link(std::string(link) + std::string(513, 'x'), identity(), now);
    stopped(long_link, Error::invalid_input, now);
    for (auto budget : { 0ms, -1ms, 60001ms }) {
        VkProvisioner p(link, identity(), now, budget);
        stopped(p, Error::invalid_input, now);
    }
    auto bad = identity();
    bad.device_id = "not-a-uuid";
    VkProvisioner p(link, bad, now);
    stopped(p, Error::invalid_input, now);
    bad = identity();
    bad.login_device_id[0] = 'z';
    VkProvisioner p2(link, bad, now);
    stopped(p2, Error::invalid_input, now);
    VkProvisioner overflow(link, identity(), Clock::time_point::max() - 1ms);
    stopped(overflow, Error::invalid_input, now);
}
void relay_uris()
{
    for (const auto& [uri, port, transport] : std::array<std::tuple<const char*, int, ControlTransport>, 4> { { std::tuple { "turn:203.0.113.42", 3478, ControlTransport::udp }, { "turn:relay.okcdn.ru:65535?transport=tcp", 65535, ControlTransport::tcp }, { "turns:okcdn.ru", 5349, ControlTransport::tls }, { "turns:r-1.okcdn.ru:443?transport=tcp", 443, ControlTransport::tls } } }) {
        auto e = parse_relay_uri(uri);
        CHECK(e && e->port == port && e->transport == transport);
    }
    for (auto bad : { "", "stun:203.0.113.42:3478", "https://relay.okcdn.ru", "turn://203.0.113.42:3478", "turn:203.0.113.42:0", "turn:203.0.113.42:65536", "turn:203.0.113.42:3478junk", "turn:203.0.113.42:", "turn:203.0.113.42:-1", "turn:203.0.113.42:3478/path", "turn:user@203.0.113.42:3478", "turn:relay.okcdn.ru.evil", "turn:evilokcdn.ru", "turn:relay.okcdn.ru.", "turn:relay..okcdn.ru", "turn:-bad.okcdn.ru", "turn:relay.okcdn.ru#x", "turn:relay.okcdn.ru%00", "turn:localhost", "turn:127.0.0.1", "turn:10.0.0.1", "turn:100.64.0.1", "turn:169.254.1.1", "turn:172.16.0.1", "turn:192.168.1.1", "turn:0.0.0.0", "turn:224.0.0.1", "turn:255.255.255.255", "turn:198.18.0.1", "turn:203.000.113.42", "turn:203.0.113.999", "turn:[::1]:3478", "turn:relay.okcdn.ru?transport=sctp", "turns:relay.okcdn.ru?transport=udp", "turn:relay.okcdn.ru?transport=tcp&x=y", "turn:relay.okcdn.ru?transport=udp?x=y", "turn:relay.okcdn.ru?", "turn:relay.okcdn.ru\r\n" })
        CHECK(!parse_relay_uri(bad));
}
void rejection()
{
    auto now = Clock::now();
    for (int i = 0; i < 5; ++i) {
        for (const auto& [status, body, error, code] : std::array<std::tuple<int, std::string, Error, int>, 6> { { std::tuple { 403, std::string("secret remote error"), Error::http, 403 }, { 302, std::string("secret redirect"), Error::http, 302 }, { 200, std::string(R"({"error":{"error_code":14,"error_msg":"secret","captcha_sid":"secret"}})"), Error::captcha_required, 14 }, { 200, std::string(R"({"error":{"error_code":15,"error_msg":"secret"}})"), Error::provider_rejected, 15 }, { 200, std::string(R"({"error_code":42,"error_msg":"secret"})"), Error::provider_rejected, 42 }, { 200, std::string("{}"), Error::malformed_response, 0 } } }) {
            VkProvisioner p(link, identity(), now);
            advance(p, i, now);
            auto r = p.request(now);
            CHECK(r);
            CHECK(!p.accept(r->stage, status, body, now));
            CHECK(p.failure().stage == r->stage && p.failure().code == code);
            stopped(p, r->stage == Stage::join && body == "{}" ? Error::join_missing_turn_server : error, now);
        }
    }
    for (auto body : { R"({"error":null})", R"({"error":{"error_code":"14"}})", R"({"error":{"error_code":2147483648}})", R"({"error":{"error_code":-1}})" }) {
        VkProvisioner p(link, identity(), now);
        auto r = p.request(now);
        CHECK(!p.accept(r->stage, 200, body, now));
        stopped(p, Error::malformed_response, now);
    }
    for (auto uri : { "turn:127.0.0.1", "turns:relay.okcdn.ru?transport=udp" }) {
        VkProvisioner p(link, identity(), now);
        advance(p, 4, now);
        auto r = p.request(now);
        auto j = Json::parse(replies[4]);
        j["turn_server"]["urls"][0] = uri;
        CHECK(!p.accept(r->stage, 200, j.dump(), now));
        stopped(p, Error::invalid_relay, now);
    }
}
void json_bounds()
{
    auto now = Clock::now();
    std::vector<std::string> bad = { "", "[]", "null", "{", R"({"response":{"token":1}})", R"({"response":{"token":""}})", R"({"response":{"token":"good","token":"other"}})", R"({"response":{"token":"good"},"response":{"token":"other"}})", R"({"response":{"token":"bad\u0000"}})", R"({"response":{"token":"bad\n"}})", R"({"response":{"token":"one"}})" + std::string("trailing"), std::string("{\"x\":\"") + char(0xff) + "\"}", Json({ { "response", { { "token", std::string(8193, 'x') } } } }).dump() };
    auto nested = Json::object();
    auto* at = &nested;
    for (int i = 0; i < 20; ++i) {
        (*at)["x"] = Json::object();
        at = &(*at)["x"];
    }
    bad.push_back(nested.dump());
    Json many = { { "response", { { "token", "good" } } }, { "ignored", Json::array() } };
    for (int i = 0; i < 5000; ++i)
        many["ignored"].push_back(0);
    bad.push_back(many.dump());
    for (const auto& body : bad) {
        VkProvisioner p(link, identity(), now);
        auto r = p.request(now);
        CHECK(!p.accept(r->stage, 200, body, now));
        stopped(p, Error::malformed_response, now);
    }
    VkProvisioner large(link, identity(), now);
    auto r = large.request(now);
    CHECK(!large.accept(r->stage, 200, std::string(response_cap + 1, ' '), now));
    stopped(large, Error::response_limit, now);
    // Exact byte/token limits are admitted; escaped equivalent duplicate keys
    // and expansion of remote tokens beyond the outbound cap are rejected.
    VkProvisioner exact(link, identity(), now);
    auto exact_request = exact.request(now);
    auto exact_body = Json({ { "response", { { "token", std::string(8192, 'A') } } } }).dump();
    exact_body.resize(response_cap, ' ');
    CHECK(exact.accept(exact_request->stage, 200, exact_body, now));
    CHECK(exact.request(now));
    VkProvisioner escaped_duplicate(link, identity(), now);
    auto duplicate_request = escaped_duplicate.request(now);
    CHECK(!escaped_duplicate.accept(duplicate_request->stage, 200, R"({"response":{"token":"a","\u0074oken":"b"}})", now));
    stopped(escaped_duplicate, Error::malformed_response, now);
    VkProvisioner expansion(link, identity(), now);
    auto first = expansion.request(now);
    CHECK(expansion.accept(first->stage, 200, Json({ { "response", { { "token", std::string(8192, '%') } } } }).dump(), now));
    auto second = expansion.request(now);
    CHECK(second && second->form_body.size() <= request_cap);
    CHECK(expansion.accept(second->stage, 200, Json({ { "response", { { "user_id", -1 }, { "secret", std::string(8192, '%') } } } }).dump(), now));
    CHECK(!expansion.request(now));
    stopped(expansion, Error::response_limit, now);
    for (auto id : { "1.5", "0", "9223372036854775808", "-9223372036854775809", "true", "\"123\"" }) {
        VkProvisioner p(link, identity(), now);
        advance(p, 1, now);
        auto q = p.request(now);
        CHECK(!p.accept(q->stage, 200, std::string("{\"response\":{\"secret\":\"x\",\"user_id\":") + id + "}}", now));
        stopped(p, Error::malformed_response, now);
    }
    for (auto mutate : { 0, 1, 2, 3, 4, 5 }) {
        auto j = Json::parse(replies[4]);
        auto& t = j["turn_server"];
        if (mutate == 0)
            t["urls"] = Json::array();
        if (mutate == 1)
            t["urls"] = Json::array({ nullptr });
        if (mutate == 2)
            t["urls"] = std::vector<std::string>(9, "turn:203.0.113.42");
        if (mutate == 3)
            t["credential"] = std::string(1025, 'p');
        if (mutate == 4)
            t["username"] = false;
        if (mutate == 5)
            j.erase("turn_server");
        VkProvisioner p(link, identity(), now);
        advance(p, 4, now);
        auto q = p.request(now);
        CHECK(!p.accept(q->stage, 200, j.dump(), now));
        auto expected = Error::join_invalid_turn_fields;
        if (mutate == 1)
            expected = Error::invalid_relay;
        if (mutate == 5)
            expected = Error::join_missing_turn_server;
        stopped(p, expected, now);
        constexpr int field_codes[] = { 4, 0, 4, 2, 1, 0 };
        CHECK(p.failure().code == field_codes[mutate]);
    }
}
void lifecycle()
{
    auto now = Clock::now();
    VkProvisioner p(link, identity(), now, 1s);
    CHECK(!p.accept(Stage::anonymous_token, 200, replies[0], now));
    auto r = p.request(now);
    CHECK(r && r->deadline == now + 1s);
    CHECK(!p.accept(Stage::join, 200, replies[4], now));
    CHECK(p.stage() == Stage::anonymous_token);
    CHECK(p.accept(r->stage, 200, replies[0], now));
    CHECK(!p.accept(r->stage, 200, replies[0], now));
    CHECK(!p.request(now + 1s));
    stopped(p, Error::timeout, now + 1s);
    VkProvisioner late(link, identity(), now, 1s);
    auto q = late.request(now);
    CHECK(!late.accept(q->stage, 200, replies[0], now + 1s));
    stopped(late, Error::timeout, now + 1s);
    VkProvisioner request_late(link, identity(), now);
    auto late_request = request_late.request(now);
    CHECK(!request_late.accept(late_request->stage, 200, replies[0], now + 15s));
    stopped(request_late, Error::timeout, now + 15s);
    VkProvisioner total_late(link, identity(), now);
    for (int i = 0; i < 4; ++i) {
        auto work = total_late.request(now + 14s * i);
        CHECK(work && total_late.accept(work->stage, 200, replies[i], now + 14s * (i + 1)));
    }
    auto final_work = total_late.request(now + 56s);
    CHECK(final_work && final_work->deadline == now + 60s);
    CHECK(!total_late.accept(final_work->stage, 200, replies[4], now + 60s));
    stopped(total_late, Error::timeout, now + 60s);
    for (int i = 0; i < 5; ++i) {
        VkProvisioner cancelled(link, identity(), now);
        advance(cancelled, i, now);
        CHECK(cancelled.request(now));
        cancelled.abort(Error::cancelled);
        stopped(cancelled, Error::cancelled, now);
        CHECK(cancelled.failure().stage == static_cast<Stage>(i));
    }
}
} // namespace
int main(int argc, char** argv)
{
    try {
        CHECK(argc == 2);
        std::string scenario = argv[1];
        if (scenario == "happy")
            happy();
        else if (scenario == "invalid_input")
            invalid_input();
        else if (scenario == "relay_uris")
            relay_uris();
        else if (scenario == "rejection")
            rejection();
        else if (scenario == "json_bounds")
            json_bounds();
        else if (scenario == "lifecycle")
            lifecycle();
        else
            CHECK(false);
        std::cout << "PASS " << scenario << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
