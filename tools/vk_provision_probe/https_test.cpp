#include "provision/https_transport.hpp"
#include <charconv>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace wgtw::provision;
using namespace std::chrono_literals;
#define CHECK(x)                                                                          \
    do {                                                                                  \
        if (!(x))                                                                         \
            throw std::runtime_error("check failed at line " + std::to_string(__LINE__)); \
    } while (0)

int main(int argc, char** argv)
{
    try {
        CHECK(argc == 4);
        unsigned port = 0;
        auto value = std::string_view(argv[2]);
        auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), port);
        CHECK(ec == std::errc {} && end == value.data() + value.size() && port > 0 && port <= 65535);
        std::string scenario = argv[1];
        TlsFixture fixture { static_cast<unsigned short>(port), argv[3] };
        auto begin = Clock::now();
        std::atomic_bool cancelled = false;
        VkProvisioner p("https://vk.ru/call/join/fixture_ABC-123", { "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222" }, begin);
        for (int i = 0; i < (scenario == "exchange" ? 5 : 1); ++i) {
            auto request = p.request(Clock::now());
            CHECK(request);
            if (scenario == "timeout")
                request->deadline = Clock::now() + 300ms;
            std::jthread cancel_thread;
            if (scenario == "cancel")
                cancel_thread = std::jthread([&] {std::this_thread::sleep_for(150ms);cancelled.store(true); });
            auto result = send_fixture_https(*request, cancelled, fixture);
            if (scenario == "exchange") {
                CHECK(result.error == Error::none && result.status == 200);
                CHECK(p.accept(request->stage, result.status, result.body, Clock::now()));
            } else {
                Error expected = Error::http;
                if (scenario == "untrusted" || scenario == "wrong_host")
                    expected = Error::tls;
                else if (scenario == "oversize" || scenario == "headers")
                    expected = Error::response_limit;
                else if (scenario == "timeout")
                    expected = Error::timeout;
                else if (scenario == "cancel")
                    expected = Error::cancelled;
                else if (scenario == "disconnect")
                    expected = Error::network;
                CHECK(result.error == expected && result.body.empty());
                if (scenario == "redirect")
                    CHECK(result.status == 302);
                if (scenario == "rejected")
                    CHECK(result.status == 403);
                p.abort(result.error);
                CHECK(p.stage() == Stage::failed && !p.credentials());
                CHECK(!p.request(Clock::now()));
            }
        }
        if (scenario == "exchange") {
            CHECK(p.stage() == Stage::complete && p.credentials());
            CHECK(p.credentials()->username == "2147483647:fixture");
            CHECK(p.credentials()->password == "fixture-pass+/=&");
            CHECK(p.credentials()->endpoints.size() == 3);
        }
        CHECK(Clock::now() - begin < 5s);
        // Pure preflight failures never reach even the local listener.
        Request invalid { Stage::complete, "x=y", Clock::now() + 1s };
        cancelled = false;
        CHECK(send_fixture_https(invalid, cancelled, fixture).error == Error::transport_configuration);
        invalid.stage = Stage::preview;
        invalid.deadline = Clock::now() - 1ms;
        CHECK(send_fixture_https(invalid, cancelled, fixture).error == Error::timeout);
        invalid.deadline = Clock::now() + 20s;
        CHECK(send_fixture_https(invalid, cancelled, fixture).error == Error::transport_configuration);
        invalid.deadline = Clock::now() + 1s;
        cancelled = true;
        CHECK(send_fixture_https(invalid, cancelled, fixture).error == Error::cancelled);
        std::cout << "PASS " << scenario << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
