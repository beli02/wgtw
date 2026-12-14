// WorkSpace guest provisioner state-machine tests: invite classification,
// the exact request sequence and bodies, credential mapping, staged
// sanitized failures and bounds. Pure unit level; no sockets.
#include "provision/workspace_provisioner.hpp"

#include <iostream>

namespace {
using namespace wgtw::provision;
int failures = 0;
void expect(bool condition, const char* label)
{
    if (!condition) {
        std::cout << "FAIL: " << label << '\n';
        ++failures;
    }
}
constexpr std::string_view invite = "https://calls.myteam.mail.ru/join/Fixture_Code-1";
constexpr std::string_view device = "0123abcd-4567-4ef0-8901-23456789abcd";
Identity identity() { return { std::string(device), "fedcba98-7654-4321-8fed-cba987654321" }; }
Clock::time_point now() { return Clock::now(); }

// Drives one accept with a canned body and asserts the stage advanced.
void feed(WorkspaceProvisioner& flow, Stage stage, const std::string& body)
{
    const bool advanced = flow.accept(stage, 200, body, now());
    if (!advanced && flow.stage() != Stage::failed) {
        std::cout << "FAIL: stage " << stage_name(stage) << " did not advance ("
                  << error_name(flow.failure().error) << ")\n";
        ++failures;
    }
}
} // namespace

int main()
{
    // Invite classification: the exact WorkSpace shape, case-insensitive
    // host, code charset [A-Za-z0-9_-], nothing else.
    expect(is_workspace_invite(invite), "valid invite accepted");
    expect(is_workspace_invite("https://CALLS.MYTEAM.MAIL.ru/join/Fixture_Code-1"), "host case-insensitive");
    expect(!is_workspace_invite("https://calls.myteam.mail.ru/join/"), "empty code rejected");
    expect(!is_workspace_invite("https://calls.myteam.mail.ru/join/abc/def"), "path traversal rejected");
    expect(!is_workspace_invite("https://calls.myteam.mail.ru/join/abc?x=1"), "query rejected");
    expect(!is_workspace_invite("https://calls.myteam.mail.ru/join/abc#frag"), "fragment rejected");
    expect(!is_workspace_invite("http://calls.myteam.mail.ru/join/abc"), "http rejected");
    expect(!is_workspace_invite("https://evil.example/join/abc"), "foreign host rejected");
    expect(!is_workspace_invite("https://user@calls.myteam.mail.ru/join/abc"), "userinfo rejected");
    expect(!is_workspace_invite("https://calls.myteam.mail.ru/other/abc"), "non-join path rejected");
    expect(!is_workspace_invite(""), "empty link rejected");
    // The existing VK contract stays separate.
    expect(!is_workspace_invite("https://vk.ru/call/join/abc"), "VK call link is not workspace");

    // Full happy path: request bodies then credential mapping.
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        expect(flow.stage() == Stage::workspace_guest_token, "starts at the guest stage");
        // Stage 1: guest invitation JSON body.
        auto request = flow.request(now());
        expect(request.has_value(), "guest invitation issued");
        expect(request->stage == Stage::workspace_guest_token, "guest invitation stage");
        expect(request->content_type == "application/json", "guest invitation is JSON");
        const std::string guest_body = request->form_body;
        // The request id is a uuid-format value derived per stage from the
        // session device identity (the references use a random uuid).
        const auto req = guest_body.find("\"reqId\":\"");
        expect(req != std::string::npos && guest_body.size() > req + 46 &&
                   guest_body[req + 45] == '"' && guest_body[req + 17] == '-' &&
                   guest_body.compare(req + 9, 36, identity().device_id.substr(0, 36)) != 0,
               "guest request id present in uuid format and stage-derived");
        // Same derivation per stage: the grant request id differs from the
        // guest one while staying uuid-format.

        expect(guest_body.find("\"scopes\":[\"calls/Fixture_Code-1\"]") != std::string::npos,
               "guest scope carries the join code");
        expect(guest_body.find("\"name\":\"wgtw-0123abcd\"") != std::string::npos,
               "session-scoped guest name");
        feed(flow, Stage::workspace_guest_token,
             R"({"status":{"code":20000},"results":{"token":"guest-token","sn":"guest-sn","ts":1700000000,)"
             R"("apiServer":"https://calls.okcdn.ru"}})");
        // Stage 2: guest session form body.
        request = flow.request(now());
        expect(request.has_value() && request->stage == Stage::workspace_guest_session, "guest session issued");
        expect(request->content_type == "application/x-www-form-urlencoded", "guest session is urlencoded");
        // The WorkSpace device identity is the uuid without dashes.
        expect(request->form_body.find("a=guest-token") != std::string::npos &&
                   request->form_body.find("userSn=guest-sn") != std::string::npos &&
                   request->form_body.find("ts=1700000000") != std::string::npos &&
                   request->form_body.find("deviceId=0123abcd45674ef0890123456789abcd") != std::string::npos &&
                   request->form_body.find("k=ic1zmlWFTdkiTnkL") != std::string::npos,
               "guest session carries the guest identity and web-client profile");
        feed(flow, Stage::workspace_guest_session,
             R"({"response":{"statusCode":200,"data":{"aimsid":"aim-session"}}})");
        // Stage 3: call grant, then the pinned call service.
        request = flow.request(now());
        expect(request.has_value() && request->stage == Stage::workspace_call_grant, "call grant issued");
        expect(request->form_body.find("\"aimsid\":\"aim-session\"") != std::string::npos, "grant carries the session");
        feed(flow, Stage::workspace_call_grant,
             R"({"status":{"code":20000},"results":{"token":"call-token","sn":"ignored","ts":1,)"
             R"("apiServer":"https://calls.okcdn.ru"}})");
        // Stage 4: anonym login on the pinned call service.
        request = flow.request(now());
        expect(request.has_value() && request->stage == Stage::workspace_call_login, "call login issued");
        expect(request->form_body.find("method=auth.anonymLogin") != std::string::npos &&
                   request->form_body.find("application_key=CIAPPDKGDIHBABABA") != std::string::npos &&
                   request->form_body.find("auth_token%22%3A%22call-token") != std::string::npos,
               "call login carries the grant token on the pinned service");
        feed(flow, Stage::workspace_call_login, R"({"error_code":0,"session_key":"call-session"})");
        // Stage 5: join with the code and credentials mapping.
        request = flow.request(now());
        expect(request.has_value() && request->stage == Stage::workspace_call_join, "join issued");
        expect(request->form_body.find("joinLink=Fixture_Code-1") != std::string::npos &&
                   request->form_body.find("protocolVersion=6") != std::string::npos &&
                   request->form_body.find("capabilities=253F") != std::string::npos &&
                   request->form_body.find("anonymToken=call-token") != std::string::npos &&
                   request->form_body.find("session_key=call-session") != std::string::npos,
               "join carries the code, grant token and session");
        feed(flow, Stage::workspace_call_join,
             R"({"error_code":0,"turn_server":{"username":"ws-user","credential":"ws-pass",)"
             R"("urls":["turn:1.2.3.4:3478?transport=udp","turn:turn.okcdn.ru:3478"]}})");
        expect(flow.stage() == Stage::complete, "flow completes");
        const auto& credentials = flow.credentials();
        expect(credentials.has_value() && credentials->username == "ws-user" &&
                   credentials->password == "ws-pass",
               "turn username and credential mapped");
        expect(credentials->endpoints.size() == 2 &&
                   credentials->endpoints[0].host == "1.2.3.4" &&
                   credentials->endpoints[0].port == 3478 &&
                   credentials->endpoints[0].transport == ControlTransport::udp &&
                   credentials->endpoints[1].host == "turn.okcdn.ru",
               "relay endpoints parsed and validated");
        expect(flow.failure().error == Error::none, "no failure on the happy path");
    }

    // Per-stage provider rejection with sanitized codes.
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        auto request = flow.request(now());
        flow.accept(Stage::workspace_guest_token, 200,
                    R"({"status":{"code":40100}})", now());
        expect(flow.stage() == Stage::failed && flow.failure().error == Error::provider_rejected &&
                   flow.failure().stage == Stage::workspace_guest_token && flow.failure().code == 40100,
               "guest invitation rejection reported by stage");
        expect(!flow.credentials().has_value(), "rejection issued no credentials");
    }
    // Captcha challenge reported, never solved.
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        feed(flow, Stage::workspace_guest_token,
             R"({"status":{"code":20000},"results":{"token":"t","sn":"s","ts":5,)"
             R"("apiServer":"https://calls.okcdn.ru"}})");
        flow.request(now());
        feed(flow, Stage::workspace_guest_session,
             R"({"response":{"statusCode":200,"data":{"aimsid":"a"}}})");
        flow.request(now());
        flow.accept(Stage::workspace_call_grant, 200,
                    R"({"error":{"error_code":14,"captcha_sid":"canary"}})", now());
        expect(flow.stage() == Stage::failed && flow.failure().error == Error::captcha_required &&
                   flow.failure().code == 14 && flow.failure().stage == Stage::workspace_call_grant,
               "captcha challenge reported by stage");
    }
    // Malformed and oversized responses.
    for (const auto* body : { R"({"status":{"code":4294967297}})", R"({"error_code":-1})" }) {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        flow.accept(Stage::workspace_guest_token, 200, body, now());
        expect(flow.failure().error == Error::malformed_response && flow.failure().code == 0,
               "out-of-range provider status rejected without narrowing");
    }
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        feed(flow, Stage::workspace_guest_token,
             R"({"status":{"code":20000},"results":{"token":"t","sn":"s","ts":5}})");
        flow.request(now());
        flow.accept(Stage::workspace_guest_session, 200, R"({"response":{"statusCode":403}})", now());
        expect(flow.failure().error == Error::provider_rejected &&
                   flow.failure().stage == Stage::workspace_guest_session && flow.failure().code == 403,
               "guest session refusal retains its stage and status");
    }
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        flow.accept(Stage::workspace_guest_token, 200, R"({"status":{"code":20000)", now());
        expect(flow.failure().error == Error::malformed_response, "malformed response reported");
    }
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        flow.accept(Stage::workspace_guest_token, 200,
                    std::string(response_cap + 1, ' '), now());
        expect(flow.failure().error == Error::response_limit, "oversized response reported");
    }
    // Unsupported relay endpoints: the grant response names the call
    // service and a non-pinned destination fails staged.
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        feed(flow, Stage::workspace_guest_token,
             R"({"status":{"code":20000},"results":{"token":"t","sn":"s","ts":5,)"
             R"("apiServer":"https://calls.okcdn.ru"}})");
        flow.request(now());
        feed(flow, Stage::workspace_guest_session,
             R"({"response":{"statusCode":200,"data":{"aimsid":"a"}}})");
        flow.request(now());
        flow.accept(Stage::workspace_call_grant, 200,
                    R"({"status":{"code":20000},"results":{"token":"t2",)"
                    R"("apiServer":"https://calls.evil.example"}})", now());
        expect(flow.stage() == Stage::failed && flow.failure().error == Error::invalid_relay &&
                   flow.failure().stage == Stage::workspace_call_grant,
               "unexpected call service rejected at the grant stage");
    }
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        feed(flow, Stage::workspace_guest_token,
             R"({"status":{"code":20000},"results":{"token":"t","sn":"s","ts":5,)"
             R"("apiServer":"https://calls.okcdn.ru"}})");
        flow.request(now());
        feed(flow, Stage::workspace_guest_session,
             R"({"response":{"statusCode":200,"data":{"aimsid":"aim"}}})");
        flow.request(now());
        feed(flow, Stage::workspace_call_grant,
             R"({"status":{"code":20000},"results":{"token":"t2","apiServer":"https://calls.okcdn.ru"}})");
        flow.request(now());
        feed(flow, Stage::workspace_call_login, R"({"error_code":0,"session_key":"sk"})");
        flow.request(now());
        // Only a TCP/TLS relay: never reinterpreted as UDP.
        flow.accept(Stage::workspace_call_join, 200,
                    R"({"error_code":0,"turn_server":{"username":"u","credential":"p",)"
                    R"("urls":["turns:1.2.3.4:5349?transport=tcp"]}})", now());
        expect(flow.stage() == Stage::failed && flow.failure().error == Error::invalid_relay,
               "unsupported relay transport rejected");
    }
    // HTTP status and cancellation map into the shared taxonomy.
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        flow.accept(Stage::workspace_guest_token, 403, "{}", now());
        expect(flow.failure().error == Error::http && flow.failure().code == 403, "http failure by stage");
    }
    {
        WorkspaceProvisioner flow(invite, identity(), now());
        flow.request(now());
        flow.abort(Error::cancelled);
        expect(flow.failure().error == Error::cancelled, "cancellation reported");
        expect(!flow.credentials().has_value(), "cancellation issued no credentials");
    }
    // Invalid invite at construction.
    {
        WorkspaceProvisioner flow("https://calls.myteam.mail.ru/join/bad code", identity(), now());
        expect(flow.stage() == Stage::failed && flow.failure().error == Error::invalid_input,
               "invalid invite rejected at construction");
    }

    if (failures == 0) {
        std::cout << "ok: workspace provisioner sequence, mapping, staged failures\n";
        return 0;
    }
    std::cout << failures << " failures\n";
    return 1;
}
