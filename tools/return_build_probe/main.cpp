// WGTW: minimal pinned reTurn build/API probe.
//
// Standalone, opt-in smoke probe (not integrated into the root CMake, not part
// of the WGTW application). Proves that the current C++20/standalone-Asio
// project can compile and link a minimal reTurn client built from the pinned
// resiprocate@370265880cf96cb67361aca3a9cddaf64c084720 source
// (rutil + vendored c-ares + reTurnCommon + reTurnClient).
//
// Network safety: no TURN server is contacted and no datagrams are sent. The
// only socket operation is binding TurnAsyncUdpSocket to IPv4 loopback with an
// OS-assigned port, after which the socket is closed and the loop drained.
//
// Compile-time static_asserts pin the public client API surface; they fail the
// build if any expected member is absent.

#include <asio.hpp>

#include <cstdint>
#include <iostream>
#include <memory>
#include <type_traits>

#include <rutil/Data.hxx>
#include <reTurn/StunTuple.hxx>
#include <reTurn/DataBuffer.hxx>
#include <reTurn/client/TurnAsyncUdpSocket.hxx>
#include <reTurn/client/TurnAsyncSocketHandler.hxx>
#include <reTurn/client/ErrorCode.hxx>

namespace {

static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::createAllocation)>::value,
    "createAllocation must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::refreshAllocation)>::value,
    "refreshAllocation must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::destroyAllocation)>::value,
    "destroyAllocation must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::setActiveDestination)>::value,
    "setActiveDestination must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::clearActiveDestination)>::value,
    "clearActiveDestination must exist");
static_assert(std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::send)>::value,
              "send (framed) must exist");
static_assert(std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::sendTo)>::value,
              "sendTo (framed) must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::sendUnframed)>::value,
    "sendUnframed must exist");
static_assert(std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::close)>::value,
              "close must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::turnReceive)>::value,
    "turnReceive must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::getBindError)>::value,
    "getBindError must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::getConnectedAddress)>::value,
    "getConnectedAddress must exist");
static_assert(
    std::is_member_function_pointer<decltype(&reTurn::TurnAsyncSocket::getConnectedPort)>::value,
    "getConnectedPort must exist");

class ProbeHandler : public reTurn::TurnAsyncSocketHandler {
public:
    unsigned int allocation_failures = 0;
    unsigned int unexpected_events = 0;
    ~ProbeHandler() override = default;
    void onConnectSuccess(unsigned int, const asio::ip::address&, unsigned short) override {}
    void onConnectFailure(unsigned int, const asio::error_code&) override {}
    void onSharedSecretSuccess(unsigned int, const char*, unsigned int, const char*,
                               unsigned int) override
    {
        // This callback carries username+password; an adapter must not log them.
    }
    void onSharedSecretFailure(unsigned int, const asio::error_code&) override {}
    void onBindSuccess(unsigned int, const reTurn::StunTuple&, const reTurn::StunTuple&) override {}
    void onBindFailure(unsigned int, const asio::error_code&, const reTurn::StunTuple&) override {}
    void onAllocationSuccess(unsigned int, const reTurn::StunTuple&, const reTurn::StunTuple&,
                             unsigned int, unsigned int, uint64_t) override
    {
        ++unexpected_events;
    }
    void onAllocationFailure(unsigned int, const asio::error_code& error) override
    {
        ++allocation_failures;
        if (error != asio::error_code(reTurn::NotConnected, asio::error::misc_category))
            ++unexpected_events;
    }
    void onRefreshSuccess(unsigned int, unsigned int) override {}
    void onRefreshFailure(unsigned int, const asio::error_code&) override {}
    void onSetActiveDestinationSuccess(unsigned int) override {}
    void onSetActiveDestinationFailure(unsigned int, const asio::error_code&) override {}
    void onClearActiveDestinationSuccess(unsigned int) override {}
    void onClearActiveDestinationFailure(unsigned int, const asio::error_code&) override {}
    void onChannelBindRequestSent(unsigned int, unsigned short) override {}
    void onChannelBindSuccess(unsigned int, unsigned short) override {}
    void onChannelBindFailure(unsigned int, const asio::error_code&) override {}
    void onReceiveSuccess(unsigned int, const asio::ip::address&, unsigned short,
                          const std::shared_ptr<reTurn::DataBuffer>&) override
    {
    }
    void onReceiveFailure(unsigned int, const asio::error_code&) override {}
    void onSendSuccess(unsigned int) override { ++unexpected_events; }
    void onSendFailure(unsigned int, const asio::error_code&) override { ++unexpected_events; }
    void onIncomingBindRequestProcessed(unsigned int, const reTurn::StunTuple&) override {}
};

} // namespace

int main()
{
    asio::io_context io;

    ProbeHandler handler;

    // Construction smoke test. TurnAsyncUdpSocket's constructor binds the UDP
    // socket; we bind only IPv4 loopback with an OS-assigned port. No datagram
    // is sent and no TURN server is contacted.
    auto socket = std::make_shared<reTurn::TurnAsyncUdpSocket>(
        io, &handler, asio::ip::make_address("127.0.0.1"), 0);

    const asio::error_code bindError = socket->getBindError();
    if (bindError) {
        std::cerr << "FAIL: loopback bind failed: " << bindError.message() << "\n";
        return 1;
    }
    std::cout << "ok: TurnAsyncUdpSocket constructed; loopback bind succeeded "
              << "(error=\"" << bindError.message() << "\")\n";

    // createAllocation with no prior connect(): doCreateAllocation returns
    // early (onAllocationFailure is queued via asio::dispatch but not run
    // unless the loop is pumped). No network traffic is sent.
    socket->createAllocation(reTurn::TurnAsyncSocket::UnspecifiedLifetime,
                             reTurn::TurnAsyncSocket::UnspecifiedBandwidth,
                             reTurn::StunMessage::PropsNone, 0, reTurn::StunTuple::UDP);
    std::cout << "ok: createAllocation() invoked (no connect, no allocation, no send)\n";

    // Bounded close, then drain the loop while socket and handler are alive so
    // any posted completion handlers execute before destruction.
    socket->TurnAsyncSocket::close();
    int pumped = 0;
    while (pumped < 16 && io.poll_one()) {
        ++pumped;
    }
    std::cout << "ok: close() issued; pumped " << pumped << " completion(s)\n";

    if (!io.stopped() || handler.allocation_failures != 1 || handler.unexpected_events) {
        std::cerr << "FAIL: expected one NotConnected callback, no sends and complete drain\n";
        return 1;
    }

    std::cout << "ok: minimal reTurn client build/API probe passed\n";
    return 0;
}
