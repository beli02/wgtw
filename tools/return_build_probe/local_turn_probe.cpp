// WGTW: local coturn TURN allocation probe (client side).
//
// Proves one authenticated UDP TURN allocation carries exact datagrams to and
// from one fixed loopback UDP peer, refreshes, and closes within a deadline.
// Local loopback only; no VPN, SRTP, VK or public network.
//
// The probe is a pure reTurn client: it connects to a coturn instance that is
// launched and terminated by the separate fixture runner (run_local_test.py),
// never by this probe.  This keeps fixture lifecycle out of the client under
// test and makes the probe deterministic.
//
// Usage:
//   local_turn_probe --port <control-port> --realm <realm>
//                    --user <user> --pass <pass>
//                    [--lifetime <secs>] [--cap <bytes>]
//
// C++20, standalone Asio, pinned reTurn, OpenSSL 3.6.4.

#include <asio.hpp>

#include <algorithm>
#include <chrono>
#include <charconv>
#include <limits>
#include <cstdint>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <rutil/Data.hxx>
#include <reTurn/StunTuple.hxx>
#include <reTurn/DataBuffer.hxx>
#include <reTurn/client/TurnAsyncUdpSocket.hxx>
#include <reTurn/client/TurnAsyncSocketHandler.hxx>

namespace {

constexpr std::chrono::steady_clock::duration kPhaseDeadline = std::chrono::seconds(20);
constexpr std::size_t kDefaultPayloadCap = 1200;   // application payload cap
constexpr unsigned int kDefaultAllocateLifetime = 600;  // requested lifetime (secs)
constexpr unsigned short kDefaultControlPort = 3478;

struct Config {
   unsigned short controlPort = kDefaultControlPort;
   std::string realm = "wgtw";
   std::string user = "wgtw-probe-user";
   std::string pass = "wgtw-probe-pass";   // disposable test credential
   unsigned int allocateLifetime = kDefaultAllocateLifetime;
   std::size_t payloadCap = kDefaultPayloadCap;
};

// Pump the io_context with a hard deadline.
bool pump_until(asio::io_context& io, std::function<bool()> cond,
                std::chrono::steady_clock::duration deadline)
{
   const auto start = std::chrono::steady_clock::now();
   while (std::chrono::steady_clock::now() - start < deadline && !io.stopped()) {
      if (cond()) {
         return true;
      }
      io.poll_one();
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
   }
   return cond();
}

// Pump until cond becomes true or the phase deadline expires.  A failure
// already recorded by a callback is the most specific evidence available;
// never overwrite it with a generic timeout message.
bool awaitCondition(asio::io_context& io, std::function<bool()> cond,
                    std::chrono::steady_clock::duration deadline,
                    std::string& failOut, const char* timeoutMessage)
{
   pump_until(io, [&] { return cond() || !failOut.empty(); }, deadline);
   if (!cond()) {
      if (failOut.empty()) {
         failOut = timeoutMessage;
      }
      return false;
   }
   return true;
}

// ---------------------------------------------------------------------------
// Probe state machine.  All socket callbacks run on the single io thread.
// ---------------------------------------------------------------------------
enum class FailCategory {
   None,          // no failure
   Connect,       // TURN control connect failed
   Allocation,    // allocation or refresh rejected (incl. auth rejection)
   ChannelBind,   // ChannelBind rejected by the relay
   Send,          // payload send failed
   Shutdown,      // work remained at shutdown deadline
};

class TurnProbe : public reTurn::TurnAsyncSocketHandler {
public:
   TurnProbe(asio::io_context& io, const Config& cfg)
       : io_(io), cfg_(cfg), peer_(io, asio::ip::udp::v4())
   {
   }

   ~TurnProbe() override = default;

   TurnProbe(const TurnProbe&) = delete;
   TurnProbe& operator=(const TurnProbe&) = delete;

   int run()
   {
      // ---- Bind the client socket to IPv4 loopback, OS-assigned port ------
      socket_ = std::make_shared<reTurn::TurnAsyncUdpSocket>(
          io_, this, asio::ip::make_address("127.0.0.1"), 0);
      const asio::error_code bindError = socket_->getBindError();
      if (bindError) {
         fail_ = "client socket bind failed: " + bindError.message();
         return 1;
      }
      std::cout << "ok: client socket bound to loopback"
                << " (bind status: " << bindError.message() << ")\n";

      // ---- Bind the fixed localhost test peer ----------------------------
      peer_.bind(asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
      peerEp_ = peer_.local_endpoint();
      std::cout << "ok: test peer bound to " << peerEp_.address().to_string() << ":"
                << peerEp_.port() << "\n";
      armPeerReceive();
      if (!verifyNotReadyAdmission()) return 1;
      std::cout << "ok: pre-allocation submission rejected; peer received nothing\n";

      // ---- Connect to the TURN control endpoint --------------------------
      connected_ = false;
      socket_->TurnAsyncSocket::connect("127.0.0.1", cfg_.controlPort);
      if (!awaitCondition(io_, [this] { return connected_; }, kPhaseDeadline,
                          fail_, "TURN connect did not complete")) {
         return 1;
      }
      std::cout << "ok: TURN control connected to "
                << socket_->TurnAsyncSocket::getConnectedAddress().to_string() << ":"
                << socket_->TurnAsyncSocket::getConnectedPort() << "\n";

      // ---- Long-term credentials -----------------------------------------
      socket_->setUsernameAndPassword(cfg_.user.c_str(), cfg_.pass.c_str(), false);

      // ---- Allocate, requesting UDP relay transport explicitly -----------
      allocated_ = false;
      grantedLifetime_ = 0;
      socket_->createAllocation(cfg_.allocateLifetime,
                                reTurn::TurnAsyncSocket::UnspecifiedBandwidth,
                                reTurn::StunMessage::PropsNone, 0,
                                reTurn::StunTuple::UDP);
      if (!awaitCondition(io_, [this] { return allocated_; }, kPhaseDeadline,
                          fail_, "TURN allocation did not complete")) {
         return 1;
      }
      relayEp_ = asio::ip::udp::endpoint(relayAddr_, relayPort_);
      std::cout << "ok: allocation granted, lifetime=" << grantedLifetime_
                << "s, relay=" << relayAddr_.to_string() << ":" << relayPort_
                << "\n";

      // ---- ChannelBind to the fixed peer (wait for onChannelBindSuccess) -
      // Immediate destination-selection success is not readiness: only
      // onChannelBindSuccess confirms the bind.  Record the channel number of
      // the request so a failing bind can be matched to the server error.
      channelConfirmed_ = false;
      lastBindChannel_ = 0;
      socket_->setActiveDestination(peerEp_.address(), peerEp_.port());
      if (!awaitCondition(io_, [this] { return channelConfirmed_; }, kPhaseDeadline,
                          fail_, "ChannelBind did not complete")) {
         return 1;
      }
      ready_ = true;
      std::cout << "ok: channel bound to peer " << peerEp_.address().to_string() << ":"
                << peerEp_.port() << ", channel=" << lastBindChannel_ << "\n";

      // ---- Exact bytes both ways, odd/even/cap --------------------------
      const std::array<std::size_t, 3> sizes{{1, 2, cfg_.payloadCap}};
      for (std::size_t size : sizes) {
         if (!sendAndVerify(size)) {
            fail_ = "exact-bytes exchange failed for size " + std::to_string(size);
            return 1;
         }
         std::cout << "ok: exact exchange size=" << size << " claimed=" << size
                   << " returned=" << lastReturnedSize_ << "\n";
      }

      // ---- One-payload-in-flight (bounded submission) ---------------------
      // sendAndVerify above enforces one outstanding payload at a time
      // (outstanding_ is set before send and cleared only on send completion).
      // reTurn itself enforces no application-level payload cap and its internal
      // send queue (AsyncSocketBase::mSendDataQueue) is unbounded; the WGTW
      // TurnTransport adapter must add its own cap and one-in-flight guard,
      // which submitPayload() implements here.
      //
      // Over-cap payload: the adapter must reject it before reTurn ever sees
      // it.  A rejected payload is not sent, so no send callback and no peer
      // delivery may follow (a send callback does not prove receiver delivery,
      // and here there is no send at all).
      const auto rejectsBeforeCap = adapterRejects_;
      const std::size_t overCap = cfg_.payloadCap + 1;
      std::vector<std::byte> over(overCap, std::byte{0x55});
      sendComplete_ = false;
      peerReceived_ = false;
      bool accepted = submitPayload(over.data(), over.size());
      if (accepted || adapterRejects_ != rejectsBeforeCap + 1 || sendComplete_ || peerReceived_) {
         fail_ = "over-cap payload was not rejected by the adapter";
         return 1;
      }
      // Drain briefly: with no async send started, nothing may complete.
      for (int i = 0; i < 20 && !io_.stopped(); ++i) {
         io_.poll_one();
         std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
      if (sendComplete_ || peerReceived_) {
         fail_ = "rejected over-cap payload reached the socket or the peer";
         return 1;
      }
      std::cout << "ok: over-cap payload (" << overCap
                << " bytes) rejected by adapter before reTurn send "
                << "(adapterRejects=" << adapterRejects_ << ")\n";

      // Submit a real payload, then attempt another before its async callback.
      sendComplete_ = false;
      peerReceived_ = false;
      currentSend_ = {std::byte{0x00}};
      const auto& inFlight = currentSend_;
      if (!submitPayload(inFlight.data(), inFlight.size())) return 1;
      socket_->TurnAsyncSocket::send(reinterpret_cast<const char*>(inFlight.data()),
                                     inFlight.size());
      accepted = submitPayload(inFlight.data(), inFlight.size());
      if (accepted || adapterRejects_ != rejectsBeforeCap + 2) {
         fail_ = "concurrent payload was admitted";
         return 1;
      }
      // Retain inFlight until the completion drains, including failure cleanup.
      if (!pump_until(io_, [this] { return sendComplete_ && peerReceived_; }, kPhaseDeadline) ||
          lastPeerReceived_ != inFlight) {
         fail_ = "in-flight guard test did not preserve actual packet delivery";
         return 1;
      }
      std::cout << "ok: actual concurrent submission rejected\n";

      // TURN permission is IP-based; the application must reject another port.
      asio::ip::udp::socket competitor(io_, {asio::ip::make_address("127.0.0.1"), 0});
      const auto rejectsBefore = otherPeerRejects_;
      clientReceived_ = false;
      competitor.send_to(asio::buffer(inFlight), relayEp_);
      if (!pump_until(io_, [this, rejectsBefore] { return otherPeerRejects_ > rejectsBefore; },
                      kPhaseDeadline) || clientReceived_ || !sendAndVerify(3)) {
         fail_ = "unexpected-peer rejection or subsequent legitimate exchange failed";
         return 1;
      }
      std::cout << "ok: competitor rejected; fixed peer still works\n";

      const auto inboundRejectsBefore = inboundSizeRejects_;
      clientReceived_ = false;
      peer_.send_to(asio::buffer(over), relayEp_);
      if (!pump_until(io_, [this, inboundRejectsBefore] {
             return inboundSizeRejects_ > inboundRejectsBefore;
          }, kPhaseDeadline) || clientReceived_ || !sendAndVerify(3)) {
         fail_ = "over-cap inbound rejection or subsequent recovery failed";
         return 1;
      }
      std::cout << "ok: over-cap inbound packet rejected; valid exchange recovered\n";

      // ---- Refresh --------------------------------------------------------
      refreshed_ = false;
      socket_->refreshAllocation(cfg_.allocateLifetime);
      if (!awaitCondition(io_, [this] { return refreshed_; }, kPhaseDeadline,
                          fail_, "allocation refresh did not complete")) {
         return 1;
      }
      std::cout << "ok: manual refresh accepted\n";

      return 0;
   }

   // Called on success AND failure while this callback owner remains alive.
   bool shutdown(std::chrono::steady_clock::duration budget = kPhaseDeadline)
   {
      const auto deadline = std::chrono::steady_clock::now() + budget;
      ready_ = false;
      if (socket_) socket_->TurnAsyncSocket::close();
      bool admissionClosed = verifyNotReadyAdmission(false);
      io_.restart();
      io_.run_for(std::min(budget, std::chrono::steady_clock::duration(std::chrono::milliseconds(20))));
      admissionClosed = admissionClosed && !peerReceived_;
      peerShutdown_ = true;
      std::error_code ec;
      peer_.close(ec);
      io_.restart();
      io_.run_until(deadline);
      if (!admissionClosed || !io_.stopped() || outstanding_) {
         fail_ = "shutdown deadline exceeded: owned work remains";
         failCategory_ = FailCategory::Shutdown;
         return false;
      }
      std::cout << "ok: post-close submission rejected; shutdown work drained\n";
      return true;
   }

   bool authenticationRejected() const { return authRejected_ && !allocated_; }

   const char* failure() const { return fail_.c_str(); }
   FailCategory failureCategory() const { return failCategory_; }

   // ---- reTurn::TurnAsyncSocketHandler (single io thread) ---------------
   void onConnectSuccess(unsigned int, const asio::ip::address&,
                         unsigned short) override
   {
      connected_ = true;
   }
   void onConnectFailure(unsigned int, const asio::error_code& e) override
   {
      fail_ = "TURN connect failed: " + e.message();
      failCategory_ = FailCategory::Connect;
   }
   void onSharedSecretSuccess(unsigned int, const char*, unsigned int,
                              const char*, unsigned int) override
   {
      // Credential-bearing callback; adapter must not log contents.
   }
   void onSharedSecretFailure(unsigned int, const asio::error_code&) override {}
   void onBindSuccess(unsigned int, const reTurn::StunTuple&,
                      const reTurn::StunTuple&) override
   {
   }
   void onBindFailure(unsigned int, const asio::error_code&,
                      const reTurn::StunTuple&) override
   {
   }
   void onAllocationSuccess(unsigned int, const reTurn::StunTuple&,
                            const reTurn::StunTuple& relay,
                            unsigned int lifetimeSecs, unsigned int,
                            uint64_t) override
   {
      grantedLifetime_ = lifetimeSecs;
      relayAddr_ = relay.getAddress();
      relayPort_ = static_cast<unsigned short>(relay.getPort());
      allocated_ = true;
   }
   void onAllocationFailure(unsigned int, const asio::error_code& e) override
   {
      fail_ = "TURN allocation failed (" + std::to_string(e.value())
              + "): " + e.message();
      authRejected_ = !allocated_ && e.category() == asio::error::misc_category &&
                      (e.value() == 401 || e.value() == 441);
      ready_ = false;
      failCategory_ = FailCategory::Allocation;
   }
   void onRefreshSuccess(unsigned int, unsigned int) override { refreshed_ = true; }
   void onRefreshFailure(unsigned int, const asio::error_code& e) override
   {
      fail_ = "TURN refresh failed: " + e.message();
      failCategory_ = FailCategory::Allocation;
   }
   void onSetActiveDestinationSuccess(unsigned int) override {}
   void onSetActiveDestinationFailure(unsigned int, const asio::error_code& e) override
   {
      fail_ = "setActiveDestination failed: " + e.message();
   }
   void onClearActiveDestinationSuccess(unsigned int) override {}
   void onClearActiveDestinationFailure(unsigned int, const asio::error_code&) override {}
   void onChannelBindRequestSent(unsigned int, unsigned short channel) override
   {
      // Evidence for a failing bind: record the client-side channel number
      // so it can be matched to the relay's error response (e.g. coturn's
      // "400 Bad channel number").  Channel numbers and call metadata only -
      // no payload contents or credentials.
      lastBindChannel_ = channel;
      std::cout << "note: ChannelBind request sent, channel=" << channel
                << " (0x" << std::hex << channel << std::dec << ")\n";
   }
   void onChannelBindSuccess(unsigned int, unsigned short channel) override
   {
      channelConfirmed_ = true;
      lastBindChannel_ = channel;
   }
   void onChannelBindFailure(unsigned int, const asio::error_code& e) override
   {
      fail_ = "ChannelBind failed (channel=" + std::to_string(lastBindChannel_)
              + "): " + e.message();
      failCategory_ = FailCategory::ChannelBind;
   }
   void onReceiveSuccess(unsigned int, const asio::ip::address& address,
                         unsigned short port,
                         const std::shared_ptr<reTurn::DataBuffer>& data) override
   {
      // WGTW-layer peer enforcement: validate the source BEFORE counting the
      // datagram as received. Data from any other peer is rejected, not counted.
      const asio::ip::udp::endpoint fromEndpoint(address, port);
      if (fromEndpoint != peerEp_) {
         otherPeerRejects_++;
         return;
      }
      if (data->size() == 0 || data->size() > cfg_.payloadCap) {
         inboundSizeRejects_++;
         return;
      }
      received_++;
      clientReceived_ = true;
      lastReceivedFrom_ = fromEndpoint;
      lastReceived_.assign(reinterpret_cast<const std::byte*>(data->data()),
                           reinterpret_cast<const std::byte*>(data->data()) +
                               data->size());
      lastReturnedSize_ = data->size();
   }
   void onReceiveFailure(unsigned int, const asio::error_code&) override {}
   void onSendSuccess(unsigned int) override
   {
      sendComplete_ = true;
      outstanding_ = false;
   }
   void onSendFailure(unsigned int, const asio::error_code& e) override
   {
      fail_ = "TURN send failed: " + e.message();
      failCategory_ = FailCategory::Send;
      outstanding_ = false;
   }
   void onIncomingBindRequestProcessed(unsigned int, const reTurn::StunTuple&) override {}

private:
   bool verifyNotReadyAdmission(bool observe = true)
   {
      static constexpr std::byte payload{0x42};
      peerReceived_ = false;
      sendComplete_ = false;
      if (submitPayload(&payload, 1)) return false;
      // Observe the real peer while it is still receiving, including after close.
      if (observe) {
         io_.restart();
         io_.run_for(std::chrono::milliseconds(20));
      }
      return !peerReceived_ && !sendComplete_;
   }

   // Adapter-level payload admission, mirroring the guard the WGTW
   // TurnTransport must apply before handing a payload to reTurn:
   //   - at most one payload outstanding at a time (bounded submission),
   //   - no payload above the application payload cap.
   // reTurn itself enforces neither; its internal send queue is unbounded.
   bool submitPayload(const std::byte* data, std::size_t size)
   {
      if (!ready_ || !fail_.empty() || outstanding_) {
         adapterRejects_++;
         return false;   // one payload in flight: apply backpressure
      }
      if (size > cfg_.payloadCap) {
         adapterRejects_++;
         return false;   // over cap: rejected before reTurn, never sent
      }
      (void)data;
      outstanding_ = true;
      return true;
   }

   bool sendAndVerify(std::size_t size)
   {
      currentSend_.assign(size, std::byte{});
      for (std::size_t i = 0; i < size; ++i) {
         currentSend_[i] = static_cast<std::byte>((0x37u + i) & 0xFFu);
      }

      // ---- client -> peer via the TURN channel --------------------------
      // The adapter admits at most one payload, and only within the payload
      // cap.  reTurn itself imposes no application cap and its internal send
      // queue is unbounded; this guard is the WGTW-side enforcement point.
      if (!submitPayload(currentSend_.data(), currentSend_.size())) {
         fail_ = "payload submission rejected by adapter";
         return false;
      }
      sendComplete_ = false;
      peerReceived_ = false;
      lastPeerReceived_.clear();
      sent_++;
      socket_->TurnAsyncSocket::send(reinterpret_cast<const char*>(currentSend_.data()),
                                     currentSend_.size());

      if (!pump_until(io_, [this] { return sendComplete_; }, kPhaseDeadline)) {
         fail_ = "client send did not complete";
         return false;
      }
      if (!pump_until(io_, [this] { return peerReceived_; }, kPhaseDeadline)) {
         fail_ = "peer did not receive forwarded client datagram";
         return false;
      }
      if (lastPeerReceived_.size() != currentSend_.size() ||
          !std::equal(lastPeerReceived_.begin(), lastPeerReceived_.end(),
                      currentSend_.begin())) {
         fail_ = "client->peer payload mismatch (sent=" +
                 std::to_string(currentSend_.size()) +
                 " received=" + std::to_string(lastPeerReceived_.size()) + ")";
         return false;
      }

      // ---- peer -> client via the relay ---------------------------------
      clientReceived_ = false;
      lastReceived_.clear();
      lastReceivedFrom_ = asio::ip::udp::endpoint();
      peerSendFired_ = false;
      peerSendError_.clear();
      peer_.async_send_to(
          asio::buffer(reinterpret_cast<const char*>(currentSend_.data()),
                       currentSend_.size()),
          relayEp_,
          [this](const std::error_code& ec, std::size_t) {
             peerSendError_ = ec;
             peerSendFired_ = true;
          });
      if (!pump_until(io_, [this] { return peerSendFired_; }, kPhaseDeadline)) {
         fail_ = "peer send to relay did not complete";
         return false;
      }
      if (peerSendError_) {
         fail_ = "peer send to relay failed: " + peerSendError_.message();
         return false;
      }
      if (!pump_until(io_, [this] {
             return clientReceived_ && lastReceivedFrom_ == peerEp_;
          },
          kPhaseDeadline)) {
         fail_ = "client did not receive forwarded peer datagram from peer";
         return false;
      }
      if (lastReceived_.size() != currentSend_.size() ||
          !std::equal(lastReceived_.begin(), lastReceived_.end(),
                      currentSend_.begin())) {
         fail_ = "peer->client payload mismatch (sent=" +
                 std::to_string(currentSend_.size()) +
                 " received=" + std::to_string(lastReceived_.size()) + ")";
         return false;
      }
      return true;
   }

   void armPeerReceive()
   {
      if (peerShutdown_) {
         return;
      }
      peer_.async_receive_from(
          asio::buffer(peerRecvBuf_), peerSender_,
          [this](const std::error_code& ec, std::size_t n) {
             if (!ec && n > 0) {
                peerReceived_ = true;
                lastPeerReceived_.assign(peerRecvBuf_.data(),
                                         peerRecvBuf_.data() + n);
                lastPeerReceivedFrom_ = peerSender_;
             }
             armPeerReceive();
          });
   }

   asio::io_context& io_;
   const Config& cfg_;
   std::shared_ptr<reTurn::TurnAsyncUdpSocket> socket_;
   asio::ip::udp::socket peer_;
   std::array<std::byte, 65535> peerRecvBuf_;
   asio::ip::udp::endpoint peerSender_;
   asio::ip::udp::endpoint peerEp_;
   asio::ip::udp::endpoint relayEp_;
   asio::ip::address relayAddr_;
   unsigned short relayPort_ = 0;
   unsigned int grantedLifetime_ = 0;
   unsigned short lastBindChannel_ = 0;

   bool connected_ = false;
   bool allocated_ = false;
   bool authRejected_ = false;
   bool channelConfirmed_ = false;
   bool ready_ = false;
   bool refreshed_ = false;
   bool peerShutdown_ = false;   // set before closing the peer socket in shutdown

   unsigned long long sent_ = 0;
   unsigned long long received_ = 0;
   unsigned long long adapterRejects_ = 0;   // payloads rejected by the adapter (over cap / in flight)
   unsigned long long inboundSizeRejects_ = 0;
   unsigned long long otherPeerRejects_ = 0; // datagrams received from a non-peer endpoint

   bool outstanding_ = false;
   bool sendComplete_ = false;
   bool clientReceived_ = false;
   bool peerReceived_ = false;
   bool peerSendFired_ = false;
   std::error_code peerSendError_;
   std::vector<std::byte> currentSend_;
   std::vector<std::byte> lastReceived_;
   std::vector<std::byte> lastPeerReceived_;
   asio::ip::udp::endpoint lastReceivedFrom_;
   asio::ip::udp::endpoint lastPeerReceivedFrom_;
   std::size_t lastReturnedSize_ = 0;

   std::string fail_;
   FailCategory failCategory_ = FailCategory::None;
};

// Regression for the first incorrect shutdown/classification decisions.
int lifecycleRegression()
{
   Config cfg;
   for (int code : {400, 401, 441, 500}) {
      asio::io_context io;
      TurnProbe probe(io, cfg);
      probe.onAllocationFailure(0, asio::error_code(code, asio::error::misc_category));
      if (probe.authenticationRejected() != (code == 401 || code == 441)) return 1;
      if (!probe.shutdown()) return 1;
   }
   {
      asio::io_context io;
      TurnProbe probe(io, cfg);
      const reTurn::StunTuple tuple(reTurn::StunTuple::UDP,
                                    asio::ip::make_address("127.0.0.1"), 1);
      probe.onAllocationSuccess(0, tuple, tuple, 60, 0, 0);
      probe.onRefreshFailure(0, asio::error_code(401, asio::error::misc_category));
      if (probe.authenticationRejected() || !probe.shutdown()) return 1;
   }
   {
      asio::io_context io;
      TurnProbe probe(io, cfg);
      bool fired = false;
      asio::steady_timer pending(io, std::chrono::milliseconds(30));
      pending.async_wait([&](const asio::error_code& ec) { fired = !ec; });
      if (!probe.shutdown(std::chrono::seconds(1)) || !fired) return 1;
   }
   {
      asio::io_context io;
      TurnProbe probe(io, cfg);
      asio::steady_timer pending(io, std::chrono::seconds(1));
      pending.async_wait([](const asio::error_code&) {});
      if (probe.shutdown(std::chrono::milliseconds(1))) return 1;
      pending.cancel();
      io.restart();
      io.run(); // Retain owners until deliberately cancelled work drains.
   }
   std::cout << "ok: auth classification and delayed-work shutdown regression passed\n";
   return 0;
}

} // namespace

int main(int argc, char** argv)
{
   if (argc == 2 && std::string(argv[1]) == "--self-test-lifecycle") return lifecycleRegression();
   Config cfg;
   for (int i = 1; i < argc; ++i) {
      const std::string arg = argv[i];
      if (i + 1 >= argc) { std::cerr << "missing argument value\n"; return 2; }
      const std::string value = argv[++i];
      if (arg == "--realm") cfg.realm = value;
      else if (arg == "--user") cfg.user = value;
      else if (arg == "--pass") cfg.pass = value;
      else {
         std::uint64_t number = 0;
         const auto parsed = std::from_chars(value.data(), value.data()+value.size(), number);
         if (parsed.ec != std::errc{} || parsed.ptr != value.data()+value.size() || number == 0) {
            std::cerr << "invalid numeric argument\n"; return 2;
         }
         if (arg == "--port" && number <= 65535) cfg.controlPort = static_cast<unsigned short>(number);
         else if (arg == "--cap" && number <= 65507) cfg.payloadCap = static_cast<std::size_t>(number);
         else if (arg == "--lifetime" && number <= std::numeric_limits<unsigned int>::max())
            cfg.allocateLifetime = static_cast<unsigned int>(number);
         else { std::cerr << "unknown argument or out-of-range value\n"; return 2; }
      }
   }
   asio::io_context io;
   TurnProbe probe(io, cfg);
   const int result = probe.run();
   const bool drained = probe.shutdown();
   if (result != 0 || !drained) {
      std::cerr << "FAIL: " << probe.failure() << "\n";
      return drained && probe.authenticationRejected() ? 1 : 3;
   }
   std::cout << "ok: local TURN allocation probe passed\n";
   return 0;
}
