#include "https_transport.hpp"
#include <algorithm>
#include <cstdint>
#include <curl/curl.h>
#include <limits>
#include <memory>

namespace wgtw::provision {
namespace {
    struct CurlGlobal {
        CURLcode result = curl_global_init(CURL_GLOBAL_DEFAULT);
        ~CurlGlobal()
        {
            if (result == CURLE_OK)
                curl_global_cleanup();
        }
    };
    struct Receiver {
        std::string body;
        std::size_t header_bytes = 0;
        bool limit = false;
    };
    std::size_t body_callback(char* data, std::size_t size, std::size_t count, void* user) noexcept
    {
        auto& receiver = *static_cast<Receiver*>(user);
        if (size != 0 && count > std::numeric_limits<std::size_t>::max() / size) {
            receiver.limit = true;
            return 0;
        }
        auto length = size * count;
        if (length > response_cap - receiver.body.size()) {
            receiver.limit = true;
            return 0;
        }
        try {
            receiver.body.append(data, length);
        } catch (...) {
            receiver.limit = true;
            return 0;
        }
        return length;
    }
    std::size_t header_callback(char*, std::size_t size, std::size_t count, void* user) noexcept
    {
        auto& receiver = *static_cast<Receiver*>(user);
        if (size != 0 && count > std::numeric_limits<std::size_t>::max() / size) {
            receiver.limit = true;
            return 0;
        }
        auto length = size * count;
        if (length > 16384 - receiver.header_bytes) {
            receiver.limit = true;
            return 0;
        }
        receiver.header_bytes += length;
        return length;
    }
    int progress(void* user, curl_off_t, curl_off_t, curl_off_t, curl_off_t) noexcept
    {
        return static_cast<const std::atomic_bool*>(user)->load(std::memory_order_relaxed) ? 1 : 0;
    }
    const char* url(Stage s)
    {
        switch (s) {
        case Stage::anonymous_token:
            return "https://api.vk.me/method/auth.getAnonymToken";
        case Stage::preview:
            return "https://api.vk.me/method/messages.getCallPreview";
        case Stage::call_token:
            return "https://api.vk.me/method/messages.getAnonymCallToken";
        case Stage::login:
        case Stage::join:
        case Stage::workspace_call_login:
        case Stage::workspace_call_join:
            return "https://calls.okcdn.ru/fb.do";
        case Stage::workspace_guest_token:
            return "https://u.myteam.vmailru.net/api/v150/rapi/auth/guest";
        case Stage::workspace_guest_session:
            return "https://u.myteam.vmailru.net/api/v150/wim/aim/startSession";
        case Stage::workspace_call_grant:
            return "https://u.myteam.vmailru.net/api/v150/rapi/okcalls/getAuthToken";
        default:
            return nullptr;
        }
    }
    // WorkSpace guest stages exchange JSON documents; every other stage is
    // urlencoded. The content type comes with the request.
    const char* content_type(const Request& request)
    {
        return request.content_type.empty() ? "application/x-www-form-urlencoded"
                                            : request.content_type.c_str();
    }
#ifdef WGTW_PROVISION_TESTING
    const char* fixture_host(Stage s)
    {
        switch (s) {
        case Stage::workspace_guest_token:
        case Stage::workspace_guest_session:
        case Stage::workspace_call_grant:
            return "u.myteam.vmailru.net";
        default:
            return s <= Stage::call_token ? "api.vk.me" : "calls.okcdn.ru";
        }
    }
#endif
    HttpResult perform(const Request& request, const std::atomic_bool& cancelled, unsigned short fixture_port, const char* ca_file)
    {
        if (cancelled.load(std::memory_order_relaxed))
            return { Error::cancelled, 0, {} };
        const auto* endpoint = url(request.stage);
        if (!endpoint || request.form_body.empty() || request.form_body.size() > request_cap || !std::all_of(request.form_body.begin(), request.form_body.end(), [](unsigned char c) { return c >= 33 && c <= 126; }))
            return { Error::transport_configuration, 0, {} };
        auto now = Clock::now();
        if (request.deadline <= now)
            return { Error::timeout, 0, {} };
        // Check before subtracting to keep even forged time_points bounded.
        if (request.deadline > now + std::chrono::seconds(15))
            return { Error::transport_configuration, 0, {} };
        auto timeout = std::chrono::duration_cast<std::chrono::milliseconds>(request.deadline - now).count();
        if (timeout <= 0)
            return { Error::timeout, 0, {} };
        static CurlGlobal global;
        if (global.result != CURLE_OK)
            return { Error::transport_configuration, 0, {} };
        const auto* version = curl_version_info(CURLVERSION_NOW);
        // NOSIGNAL with a synchronous DNS backend cannot enforce the DNS timeout.
        if (!version || !(version->features & CURL_VERSION_ASYNCHDNS))
            return { Error::transport_configuration, 0, {} };
        using Easy = std::unique_ptr<CURL, decltype(&curl_easy_cleanup)>;
        using List = std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>;
        const auto header = std::string("Content-Type: ") + content_type(request);
        curl_slist* raw_headers = curl_slist_append(nullptr, header.c_str());
        if (!raw_headers)
            return { Error::transport_configuration, 0, {} };
        List headers(raw_headers, curl_slist_free_all);
        auto* extended = curl_slist_append(headers.get(), "Accept: application/json");
        if (!extended)
            return { Error::transport_configuration, 0, {} };
        // curl_slist_append retains the original head when nonempty.
        Receiver receiver;
        List mapping(nullptr, curl_slist_free_all);
        // Easy cleanup happens before its callback data and borrowed lists die.
        Easy easy(curl_easy_init(), curl_easy_cleanup);
        if (!easy)
            return { Error::transport_configuration, 0, {} };
        auto set = [&](CURLoption option, auto value) { return curl_easy_setopt(easy.get(), option, value) == CURLE_OK; };
        bool configured = set(CURLOPT_URL, endpoint) && set(CURLOPT_PROTOCOLS_STR, "https") && set(CURLOPT_REDIR_PROTOCOLS_STR, "https") && set(CURLOPT_FOLLOWLOCATION, 0L) && set(CURLOPT_MAXREDIRS, 0L) && set(CURLOPT_PROXY, "") && set(CURLOPT_NOPROXY, "*") && set(CURLOPT_SSL_VERIFYPEER, 1L) && set(CURLOPT_SSL_VERIFYHOST, 2L) && set(CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2)) && set(CURLOPT_NETRC, static_cast<long>(CURL_NETRC_IGNORED)) && set(CURLOPT_POST, 1L) && set(CURLOPT_POSTFIELDS, request.form_body.data()) && set(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(request.form_body.size())) && set(CURLOPT_HTTPHEADER, headers.get()) && set(CURLOPT_USERAGENT, "WGTW/0.1") && set(CURLOPT_NOSIGNAL, 1L) && set(CURLOPT_TIMEOUT_MS, static_cast<long>(timeout)) && set(CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(std::min<std::int64_t>(5000, timeout))) && set(CURLOPT_WRITEFUNCTION, &body_callback) && set(CURLOPT_WRITEDATA, &receiver) && set(CURLOPT_HEADERFUNCTION, &header_callback) && set(CURLOPT_HEADERDATA, &receiver) && set(CURLOPT_NOPROGRESS, 0L) && set(CURLOPT_XFERINFOFUNCTION, &progress) && set(CURLOPT_XFERINFODATA, &cancelled);
#ifdef WGTW_PROVISION_TESTING
        if (fixture_port != 0) {
            const auto host = fixture_host(request.stage);
            auto rule = std::string(host) + ":443:127.0.0.1:" + std::to_string(fixture_port);
            mapping.reset(curl_slist_append(nullptr, rule.c_str()));
            configured = configured && mapping && ca_file && *ca_file && set(CURLOPT_CONNECT_TO, mapping.get()) && set(CURLOPT_CAINFO, ca_file);
        }
#else
        (void)fixture_port;
        (void)ca_file;
#endif
        if (!configured)
            return { Error::transport_configuration, 0, {} };
        timeout = std::chrono::duration_cast<std::chrono::milliseconds>(request.deadline - Clock::now()).count();
        if (timeout <= 0)
            return { Error::timeout, 0, {} };
        if (!set(CURLOPT_TIMEOUT_MS, static_cast<long>(timeout)))
            return { Error::transport_configuration, 0, {} };
        auto code = curl_easy_perform(easy.get());
        if (cancelled.load(std::memory_order_relaxed))
            return { Error::cancelled, 0, {} };
        if (receiver.limit || code == CURLE_FILESIZE_EXCEEDED)
            return { Error::response_limit, 0, {} };
        if (code == CURLE_OPERATION_TIMEDOUT)
            return { Error::timeout, 0, {} };
        if (code == CURLE_PEER_FAILED_VERIFICATION || code == CURLE_SSL_CONNECT_ERROR || code == CURLE_SSL_CERTPROBLEM || code == CURLE_SSL_CACERT_BADFILE)
            return { Error::tls, 0, {} };
        if (code != CURLE_OK)
            return { Error::network, 0, {} };
        long status = 0;
        if (curl_easy_getinfo(easy.get(), CURLINFO_RESPONSE_CODE, &status) != CURLE_OK || status < 100 || status > 599)
            return { Error::network, 0, {} };
        if (status != 200)
            return { Error::http, static_cast<int>(status), {} };
        return { Error::none, 200, std::move(receiver.body) };
    }
} // namespace
#ifndef WGTW_PROVISION_TESTING
HttpResult send_https(const Request& request, const std::atomic_bool& cancelled)
{
    return perform(request, cancelled, 0, nullptr);
}
#endif
#ifdef WGTW_PROVISION_TESTING
HttpResult send_fixture_https(const Request& request, const std::atomic_bool& cancelled, const TlsFixture& fixture)
{
    if (fixture.port == 0 || fixture.ca_file.empty())
        return { Error::transport_configuration, 0, {} };
    return perform(request, cancelled, fixture.port, fixture.ca_file.c_str());
}
#endif
} // namespace wgtw::provision
