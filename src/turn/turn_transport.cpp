#include "../net/udp_receive_buffer.hpp"
#include "turn_transport.hpp"
#include "turn_ingress.hpp"
#include "../net/endpoint_policy.hpp"
#include <reTurn/client/TurnAsyncUdpSocket.hxx>
#include <algorithm>
#include <cerrno>
#include <sys/socket.h>
#include <netinet/in.h>

namespace wgtw::turn {
namespace {
enum class Kind { unknown, dtls, srtp };
Kind classify(std::span<const std::byte> p) {
    if (p.empty()) return Kind::unknown;
    auto n=std::to_integer<unsigned>(p[0]);
    if (n>=20 && n<=63) return Kind::dtls;
    if (n>=128 && n<=191) return Kind::srtp;
    return Kind::unknown;
}
}

// Observe the public transport hook at the moment the dependency starts the
// actual queued UDP write. Control writes are STUN; media writes have a four
// byte ChannelData header. The generic reTurn send callback covers BOTH kinds.
// No dependency fields, source changes, or assumptions about callback ordering
// between a control response and its send completion are needed here.
class TrackedUdpSocket final : public reTurn::TurnAsyncUdpSocket {
public:
    using TurnAsyncUdpSocket::TurnAsyncUdpSocket;
    std::function<void(const asio::error_code&)> media_complete;
    std::function<void()> media_started;
    std::function<void(const asio::error_code&)> control_complete;
    std::function<void(const asio::error_code&)> receive_error;
    std::function<void(bool,bool)> rejected;
    asio::ip::udp::endpoint expected_control;
    TurnIngress ingress;
    bool stopping=false;
    void transportSend(const reTurn::StunTuple& to, std::vector<asio::const_buffer>& buffers) override {
        media_=false;
        if (!buffers.empty() && buffers.front().size()==4) {
            auto* bytes=static_cast<const unsigned char*>(buffers.front().data());
            media_=bytes[0]>=0x40 && bytes[0]<=0x4f;
        }
        if (media_ && media_started) media_started();
        if(!media_) {
            std::vector<std::byte> packet;
            std::size_t size=0;for(const auto& b:buffers)size+=b.size();
            if(size<=4096) {
                packet.reserve(size);
                for(const auto& b:buffers) {
                    const auto* begin=static_cast<const std::byte*>(b.data());
                    packet.insert(packet.end(),begin,begin+b.size());
                }
                ingress.observe_request(packet);
            }
        }
        reTurn::AsyncUdpSocketBase::transportSend(to,buffers);
    }
    void onSendSuccess() override {
        const bool was_media=media_; media_=false;
        if (was_media && media_complete) media_complete({});
        if (!was_media && control_complete) control_complete({});
    }
    void onSendFailure(const asio::error_code& e) override {
        const bool was_media=media_; media_=false;
        if (was_media && media_complete) media_complete(e);
        if (!was_media && control_complete) control_complete(e);
    }
    void onReceiveSuccess(const asio::ip::address& address,unsigned short port,const std::shared_ptr<reTurn::DataBuffer>& data) override {
        if(stopping)return;
        if(asio::ip::udp::endpoint(address,port)!=expected_control) {
            if(rejected)rejected(true,false);
        } else {
            auto bytes=std::span(reinterpret_cast<const std::byte*>(data->data()),data->size());
            bool over_cap=false;
            if(auto length=ingress.inspect(bytes,&over_cap)) {
                data->truncate(*length);
                handleReceivedData(address,port,data);
            } else if(rejected)rejected(false,over_cap);
        }
        if(!stopping)turnReceive();
    }
    void onReceiveFailure(const asio::error_code& error) override {
        if(stopping)return;
        if(error==asio::error::message_size) {
            if(rejected)rejected(false,true);
            turnReceive();
        } else if(receive_error)receive_error(error);
    }
private:
    bool media_=false;
};

TurnTransport::TurnTransport(asio::io_context& io, Config cfg)
    : io_(io), config_(std::move(cfg)), expiry_timer_(io), keepalive_timer_(io), peer_(config_.server_peer_address,config_.server_peer_port) {}

TurnTransport::~TurnTransport() {
    lifetime_guard_.reset();
    try { expiry_timer_.cancel(); keepalive_timer_.cancel(); } catch (...) {}
    // Defensive detachment prevents dependency callbacks from using a destroyed
    // adapter. Normal owners still close and drain before reaching this point.
    if (socket_) {
        socket_->disableTurnAsyncHandler();
        socket_->media_complete={};
        socket_->media_started={};
        socket_->control_complete={};
        socket_->receive_error={};socket_->rejected={};socket_->stopping=true;
        socket_->TurnAsyncSocket::setOnBeforeSocketClosedFp({});
        if (!closing_) { try { socket_->TurnAsyncSocket::close(); } catch (...) {} }
    }
}

void TurnTransport::post_wakeup() {
    if (!wakeup_posted_ && wakeup_cb_) {
        wakeup_posted_ = true;
        asio::post(io_, [this, guard=std::weak_ptr<int>(lifetime_guard_)]() {
            if (guard.expired()) return;
            wakeup_posted_ = false;
            if (wakeup_cb_) wakeup_cb_();
        });
    }
}

bool TurnTransport::start() {
    if (state_!=TransportState::new_) return false;
    asio::ip::address relay;
    if (!net::parse_address(config_.turn_host,relay,config_.external_network) || !config_.turn_port ||
        !net::bind_allowed(config_.local_bind_address,config_.external_network) ||
        config_.local_bind_port!=0 || !net::peer_allowed(config_.server_peer_address,config_.external_network) ||
        !config_.server_peer_port || config_.payload_cap==0 || config_.payload_cap>1200 ||
        !config_.allocate_lifetime || config_.username.empty() || config_.password.empty()) {
        fail(FailureCategory::configuration); return false;
    }
    socket_=std::make_shared<TrackedUdpSocket>(io_,this,config_.local_bind_address,0);
    socket_->TurnAsyncSocket::setOnBeforeSocketClosedFp([this](unsigned){socket_closed_=true;socket_->stopping=true;});
    socket_->expected_control={relay,config_.turn_port};
    socket_->rejected=[this](bool source,bool over_cap){
        if(source)++counters_.outer_source_rejects;else ++counters_.frame_rejects;
        if(over_cap)++counters_.inbound_size_rejects;
        post_wakeup();
    };
    socket_->receive_error=[this](const asio::error_code& error){onReceiveFailure(0,error);};
    if (auto e=socket_->getBindError()) { fail(FailureCategory::configuration,e); return false; }
    net::tune_udp_receive_buffer(static_cast<int>(socket_->getSocketDescriptor()));
    sockaddr_in address{}; socklen_t length=sizeof(address);
    if (::getsockname(static_cast<int>(socket_->getSocketDescriptor()),
                      reinterpret_cast<sockaddr*>(&address),&length)!=0) {
        fail(FailureCategory::configuration,asio::error_code(errno,asio::error::get_system_category())); return false;
    }
    local_={config_.local_bind_address,ntohs(address.sin_port)};
    socket_->control_complete=[this](const asio::error_code& e){if(e) onSendFailure(0,e);else onSendSuccess(0);};
    socket_->media_started=[this]{++counters_.media_writes_started;};
    socket_->media_complete=[this](const asio::error_code& e){media_send_complete(e);};
    socket_->setUsernameAndPassword(config_.username.c_str(),config_.password.c_str(),false);
    state_=TransportState::connecting;
    socket_->TurnAsyncSocket::connect(config_.turn_host,config_.turn_port);
    return true;
}

void TurnTransport::request_close() noexcept {
    if (closing_) return;
    closing_=true;
    try { expiry_timer_.cancel(); keepalive_timer_.cancel(); } catch (...) {}
    packets_.discard_pending(active_);
    if (socket_) { try { socket_->TurnAsyncSocket::close(); } catch (...) {} }
    else socket_closed_=true;
}

void TurnTransport::close() noexcept {
    state_=TransportState::closed;
    request_close();
}

void TurnTransport::fail(FailureCategory category, const asio::error_code& e) {
    if (is_closed() || is_failed()) return;
    failure_category_=category; error_value_=e.value(); state_=TransportState::failed;
    request_close();
    post_wakeup();
}

SendResult TurnTransport::submit(std::span<const std::byte> packet) {
    if (state_==TransportState::ready && !is_ready()) fail(FailureCategory::expiry);
    if (!is_ready()) { ++counters_.adapter_rejects; return SendResult::not_ready; }
    if (packet.empty() || packet.size()>config_.payload_cap) {
        ++counters_.adapter_rejects; return SendResult::over_cap;
    }
    const auto kind=classify(packet);
    if (kind==Kind::unknown) { ++counters_.adapter_rejects; return SendResult::failed; }
    if (!can_submit()) { ++counters_.adapter_rejects; return SendResult::in_flight; }
    if (!packets_.push(packet)) { ++counters_.adapter_rejects; return SendResult::in_flight; }
    counters_.queue_peak = std::max(counters_.queue_peak, queue_depth());
    pump();
    return SendResult::ok;
}

void TurnTransport::launch() {
    if (!active_ || !is_ready()) return;
    completed_=false;
    const auto packet = packets_.front();
    auto data=std::make_shared<reTurn::DataBuffer>(reinterpret_cast<const char*>(packet.data()),packet.size());
    // Confirmed channel only. This public API always emits TURN ChannelData and
    // cannot fall back to a direct/unframed destination when allocation is lost.
    socket_->reTurn::AsyncSocketBase::send(reTurn::StunTuple(reTurn::StunTuple::UDP,
        control_.address(),control_.port()),channel_,data);
    if (classify(packet)==Kind::dtls) ++counters_.dtls_sent; else ++counters_.srtp_sent;
}

void TurnTransport::media_send_complete(const asio::error_code& e) {
    completed_=true;
    if (!e) ++counters_.send_completions;
    else if (!is_closed()) { ++counters_.send_failures; fail(FailureCategory::send,e); }
    post_wakeup();
}

void TurnTransport::pump() {
    if (completed_) { packets_.pop(); active_=false; completed_=false; }
    if (!active_ && !packets_.empty() && is_ready()) {
        active_ = true;
        launch();
    }
}

bool TurnTransport::refresh_allocation() {
    if (!is_ready() || refresh_pending_) return false;
    refresh_pending_=true; socket_->refreshAllocation(config_.allocate_lifetime); return true;
}

void TurnTransport::onConnectSuccess(unsigned, const asio::ip::address& a, unsigned short p) {
    if (state_!=TransportState::connecting) return;
    asio::error_code error;const auto expected=asio::ip::make_address(config_.turn_host,error);
    if(error || a!=expected || p!=config_.turn_port){fail(FailureCategory::connect);return;}
    control_={a,p}; state_=TransportState::allocating;
    socket_->createAllocation(config_.allocate_lifetime,reTurn::TurnAsyncSocket::UnspecifiedBandwidth,
                             reTurn::StunMessage::PropsNone,0,reTurn::StunTuple::UDP);
}

void TurnTransport::onAllocationSuccess(unsigned,const reTurn::StunTuple&,const reTurn::StunTuple& r,
                                        unsigned lifetimeSecs,unsigned,uint64_t) {
    if (state_!=TransportState::allocating) return;
    if(!net::peer_allowed(r.getAddress(),config_.external_network) || !r.getPort() || !lifetimeSecs){fail(FailureCategory::allocation);return;}
    allocated_once_=true;
    granted_lifetime_ = lifetimeSecs;
    allocation_expiry_ = std::chrono::steady_clock::now() + std::chrono::seconds(lifetimeSecs);
    if (allocation_lifetime_cb_)
        allocation_lifetime_cb_(lifetimeSecs);
    arm_expiry();
    relay_=asio::ip::udp::endpoint(r.getAddress(),r.getPort());
    state_=TransportState::channel_binding;
    socket_->setActiveDestination(peer_.address(),peer_.port());
    post_wakeup();
}

void TurnTransport::onAllocationFailure(unsigned,const asio::error_code& e) {
    if (state_!=TransportState::allocating) return;
    auth_rejected_=!allocated_once_ && e.category()==asio::error::misc_category && (e.value()==401 || e.value()==441);
    quota_rejected_=!allocated_once_ && e.category()==asio::error::misc_category && e.value()==486;
    fail(FailureCategory::allocation,e);
    post_wakeup();
}

void TurnTransport::onChannelBindSuccess(unsigned,unsigned short channel) {
    if (state_!=TransportState::channel_binding && !is_ready()) return;
    if (channel<0x4000 || channel>0x4fff) { fail(FailureCategory::channel); return; }
    channel_=channel; state_=TransportState::ready;
    socket_->ingress.set_channel(channel);
    if(config_.binding_keepalive && !keepalive_started_) {
        keepalive_started_=true;arm_keepalive();
    }
    post_wakeup();
}

void TurnTransport::onRefreshSuccess(unsigned,unsigned lifetime) {
    if (closing_ && allocated_once_ && lifetime == 0) {
        deallocation_confirmed_ = true;
        return;
    }
    if (!is_ready()) return;
    if (!lifetime) { fail(FailureCategory::refresh); return; }
    granted_lifetime_ = lifetime;
    allocation_expiry_ = std::chrono::steady_clock::now() + std::chrono::seconds(lifetime);
    if (allocation_lifetime_cb_)
        allocation_lifetime_cb_(lifetime);
    arm_expiry();
    refresh_pending_=false; ++counters_.refreshes;
    post_wakeup();
}

void TurnTransport::onReceiveSuccess(unsigned,const asio::ip::address& address,unsigned short port,
                                     const std::shared_ptr<reTurn::DataBuffer>& data) {
    if (!is_ready()) return;
    if (asio::ip::udp::endpoint(address,port)!=peer_) { ++counters_.other_peer_rejects; return; }
    if (data->size()==0 || data->size()>config_.payload_cap) { ++counters_.inbound_size_rejects; return; }
    auto packet=std::span(reinterpret_cast<const std::byte*>(data->data()),data->size());
    auto kind=classify(packet);
    if (kind==Kind::unknown) { ++counters_.unknown_type_rejects; return; }
    if (kind==Kind::dtls) ++counters_.dtls_received; else ++counters_.srtp_received;
    if (receive_) receive_(packet);
    post_wakeup();
}

void TurnTransport::onConnectFailure(unsigned,const asio::error_code& e) { fail(FailureCategory::connect,e); post_wakeup(); }
void TurnTransport::onChannelBindFailure(unsigned,const asio::error_code& e) { fail(FailureCategory::channel,e); post_wakeup(); }
void TurnTransport::onRefreshFailure(unsigned,const asio::error_code& e) { fail(FailureCategory::refresh,e); post_wakeup(); }
void TurnTransport::onSetActiveDestinationFailure(unsigned,const asio::error_code& e) { fail(FailureCategory::channel,e); post_wakeup(); }
void TurnTransport::onReceiveFailure(unsigned,const asio::error_code& e) {
    if (is_closed() || is_failed()) return;
    ++counters_.recv_failures; fail(FailureCategory::receive,e);
    post_wakeup();
}
void TurnTransport::onSendFailure(unsigned,const asio::error_code& e) {
    if (is_closed() || is_failed()) return;
    ++counters_.send_failures; fail(FailureCategory::send,e);
    post_wakeup();
}
void TurnTransport::onSendSuccess(unsigned) { ++counters_.control_send_completions; post_wakeup(); }
void TurnTransport::onSharedSecretSuccess(unsigned,const char*,unsigned,const char*,unsigned) {}
void TurnTransport::onSharedSecretFailure(unsigned,const asio::error_code& e) { fail(FailureCategory::allocation,e); post_wakeup(); }
void TurnTransport::onBindSuccess(unsigned,const reTurn::StunTuple&,const reTurn::StunTuple&) {
    if(is_ready() && keepalive_pending_){keepalive_pending_=false;++counters_.binding_keepalives;}
}
void TurnTransport::onBindFailure(unsigned,const asio::error_code& e,const reTurn::StunTuple&) { fail(FailureCategory::receive,e); post_wakeup(); }
void TurnTransport::onSetActiveDestinationSuccess(unsigned) {}
void TurnTransport::onClearActiveDestinationSuccess(unsigned) {}
void TurnTransport::onClearActiveDestinationFailure(unsigned,const asio::error_code& e) { fail(FailureCategory::channel,e); post_wakeup(); }
void TurnTransport::onChannelBindRequestSent(unsigned,unsigned short) {}
void TurnTransport::onIncomingBindRequestProcessed(unsigned,const reTurn::StunTuple&) {}

void TurnTransport::arm_expiry() {
    expiry_timer_.expires_at(*allocation_expiry_);
    expiry_timer_.async_wait([this,guard=std::weak_ptr<int>(lifetime_guard_)](asio::error_code ec){
        if(guard.expired() || ec || is_closed() || is_failed()) return;
        fail(FailureCategory::expiry);
    });
}
void TurnTransport::arm_keepalive() {
    keepalive_timer_.expires_after(std::chrono::seconds(10));
    keepalive_timer_.async_wait([this,guard=std::weak_ptr<int>(lifetime_guard_)](asio::error_code ec){
        if(guard.expired() || ec || is_closed() || is_failed())return;
        if(!is_ready()){fail(FailureCategory::expiry);return;}
        if(keepalive_pending_){fail(FailureCategory::receive,asio::error::timed_out);return;}
        keepalive_pending_=true;
        socket_->bindRequest(); // Standard library transaction; never media or peer admission.
        if(is_ready())arm_keepalive();
    });
}
} // namespace wgtw::turn
