#include "../net/udp_receive_buffer.hpp"
#include "session_controller.hpp"
#include "../net/endpoint_policy.hpp"
#include <openssl/pem.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sstream>

namespace wgtw::session {
namespace {
void put_u32(std::array<std::byte, 16>& record, std::size_t offset, std::uint32_t value)
{
    record[offset] = std::byte(value >> 24);
    record[offset + 1] = std::byte(value >> 16);
    record[offset + 2] = std::byte(value >> 8);
    record[offset + 3] = std::byte(value);
}
std::uint32_t get_u32(std::span<const std::byte> record, std::size_t offset)
{
    return (std::uint32_t(std::to_integer<unsigned>(record[offset])) << 24) |
           (std::uint32_t(std::to_integer<unsigned>(record[offset + 1])) << 16) |
           (std::uint32_t(std::to_integer<unsigned>(record[offset + 2])) << 8) |
           std::uint32_t(std::to_integer<unsigned>(record[offset + 3]));
}
std::string read_identity_file(const std::string& path,bool secret) {
    int fd=::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return {};
    struct stat st{};std::string data;
    if(::fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_size>0 && st.st_size<=65536 &&
       (!secret || (st.st_uid==::geteuid() && (st.st_mode&0077)==0))) {
        data.resize(static_cast<std::size_t>(st.st_size));std::size_t used=0;
        while(used<data.size()) {
            const auto n=::read(fd,data.data()+used,data.size()-used);
            if(n<0 && errno==EINTR)continue;
            if(n<=0){data.clear();break;}used+=static_cast<std::size_t>(n);
        }
    }
    ::close(fd);return data;
}
const char* state_name(ControllerState s) {
    switch(s){case ControllerState::new_:return "new";case ControllerState::starting:return "starting";
    case ControllerState::turn_ready:return "turn_ready";case ControllerState::media_ready:return "media_ready";
    case ControllerState::running:return "running";case ControllerState::closing:return "closing";
    case ControllerState::closed:return "closed";case ControllerState::failed:return "failed";}return "invalid";
}
}
const char* failure_name(FailureCategory c) {
    switch(c) {
#define CATEGORY(n) case FailureCategory::n:return #n
    CATEGORY(none);CATEGORY(configuration);CATEGORY(turn_connect);CATEGORY(turn_allocation);CATEGORY(turn_channel);
    CATEGORY(turn_refresh);CATEGORY(turn_send);CATEGORY(turn_receive);CATEGORY(turn_expiry);CATEGORY(media_handshake);
    CATEGORY(media_identity);CATEGORY(media_profile);CATEGORY(media_deadline);CATEGORY(media_srtp);CATEGORY(media_io);
    CATEGORY(local_port_bind);CATEGORY(local_port_io);
#undef CATEGORY
    }return "invalid";
}
bool ProbeTracker::issue(std::uint32_t sequence, Clock::time_point now) {
    if (probe_)
        return false;
    probe_={sequence,now};
    return true;
}
bool ProbeTracker::expire(Clock::time_point now, Duration timeout) {
    if (!probe_ || now-probe_->second<timeout)
        return false;
    probe_.reset();
    return true;
}
std::optional<ProbeTracker::Duration> ProbeTracker::accept(
    std::uint32_t sequence, Clock::time_point now) {
    if (!probe_ || probe_->first!=sequence)
        return std::nullopt;
    const auto elapsed=now-probe_->second;
    probe_.reset();
    return elapsed;
}
SessionController::SessionController(asio::io_context& io,Config cfg)
    :io_(io),config_(std::move(cfg)),server_socket_(io),media_timer_(io),phase_timer_(io),liveness_timer_(io) {}
SessionController::~SessionController() {status_={};lifetime_guard_.reset();stop();}
void SessionController::notify(const std::string& s) {if(status_)status_(state_,s);}
void SessionController::fail(FailureCategory c,int value) {
    if(closing_)return;
    failure_category_=c;error_value_=value;state_=ControllerState::failed;
    notify("failed category="+std::string(failure_name(c))+" code="+std::to_string(value));stop();
}
bool SessionController::start() {
    if(state_!=ControllerState::new_)return false;
    const bool fingerprint_absent=std::all_of(config_.peer_fingerprint.begin(),config_.peer_fingerprint.end(),
        [](auto b){return b==0;});
    if(fingerprint_absent ||
       (!config_.integrated_application &&
       (!config_.local_bind_port || !config_.wg_peer_port || config_.local_bind_port==config_.wg_peer_port))) {
        fail(FailureCategory::configuration);return false;
    }
    const auto loop=asio::ip::make_address("127.0.0.1");
    if((config_.role==Role::client && (!config_.server_media_port || !net::peer_allowed(config_.server_media_address,config_.external_network))) ||
       (config_.role==Role::server && (!config_.server_media_bind_port || (!config_.relay_first && (!config_.expected_relay_port ||
        !net::peer_allowed(config_.expected_relay_address,config_.external_network))) ||
        !net::bind_allowed(config_.server_media_bind_address,config_.external_network)))) {
        fail(FailureCategory::configuration);return false;
    }
    relay_={config_.expected_relay_address,config_.expected_relay_port};
    if(!(config_.relay_first && config_.role==Role::server) && !make_media()) {
        fail(FailureCategory::configuration);return false;
    }
    if(config_.relay_first && config_.role==Role::server) {
        relay_={asio::ip::make_address("127.0.0.1"),1};
        if(!make_media()){fail(FailureCategory::configuration);return false;}
        media_.reset();relay_={};
    }
    if(config_.integrated_application) {
        // The embedding mux plane delivers WG datagrams through the sink; the
        // lane has no per-lane localhost hop socket. The media socket below
        // is unchanged.
    } else {
        local_=std::make_unique<wgtw::udp::LocalDatagramPort>(io_,wgtw::udp::LocalDatagramPort::Config{
            {loop,config_.local_bind_port},{loop,config_.wg_peer_port},1178});
        local_->set_receive_callback([this](std::span<const std::byte> p){++counters_.app_received_from_peer;submit_application(p);});
        local_->set_wakeup_callback([this]{request_service();});
        local_->set_failure_callback([this](asio::error_code ec){fail(FailureCategory::local_port_io,ec.value());});
        if(!local_->start()){fail(FailureCategory::local_port_bind);return false;}
    }
    if(config_.role==Role::client) {
        wgtw::turn::Config tc;tc.turn_host=config_.turn_host;tc.turn_port=config_.turn_port;
        tc.username=config_.turn_username;tc.password=config_.turn_password;tc.allocate_lifetime=config_.allocate_lifetime;
        tc.external_network=config_.external_network;
        tc.binding_keepalive=config_.external_network;
        tc.local_bind_address=config_.turn_bind_address;
        tc.server_peer_address=config_.server_media_address;tc.server_peer_port=config_.server_media_port;
        turn_=std::make_unique<wgtw::turn::TurnTransport>(io_,std::move(tc));
        turn_->set_receive_callback([this](std::span<const std::byte> p){receive_media(p);});
        turn_->set_wakeup_callback([this]{request_service();});
        turn_->set_allocation_lifetime_callback([this](unsigned lifetime) {
            if (allocation_lifetime_)
                allocation_lifetime_(lifetime);
        });
        state_=ControllerState::starting;
        if(!turn_->start()){fail(transport_failure(),turn_->error_value());return false;}
        arm_phase_timer(std::chrono::seconds(20));
    } else {
        relay_={config_.expected_relay_address,config_.expected_relay_port};
        asio::error_code ec;server_socket_.open(asio::ip::udp::v4(),ec);
        if(!ec)server_socket_.bind({config_.server_media_bind_address,config_.server_media_bind_port},ec);
        if(ec){fail(FailureCategory::local_port_bind,ec.value());return false;}
        net::tune_udp_receive_buffer(server_socket_.native_handle());
        state_=ControllerState::turn_ready;arm_server_receive();if(!config_.relay_first)arm_phase_timer(std::chrono::seconds(60));
        notify("listening");
    }
    return true;
}
bool SessionController::make_media() {
    auto certificate=read_identity_file(config_.cert_pem_path,false),key=read_identity_file(config_.key_pem_path,true);
    if(certificate.empty() || key.empty())return false;
    using Bio=std::unique_ptr<BIO,decltype(&BIO_free)>;
    Bio cb(BIO_new_mem_buf(certificate.data(),static_cast<int>(certificate.size())),BIO_free);
    Bio kb(BIO_new_mem_buf(key.data(),static_cast<int>(key.size())),BIO_free);
    std::unique_ptr<X509,decltype(&X509_free)> cert(cb?PEM_read_bio_X509(cb.get(),nullptr,nullptr,nullptr):nullptr,X509_free);
    // Reject encrypted keys without invoking OpenSSL's interactive password prompt.
    auto no_password=[](char*,int,int,void*){return 0;};
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> private_key(kb?PEM_read_bio_PrivateKey(kb.get(),nullptr,no_password,nullptr):nullptr,EVP_PKEY_free);
    OPENSSL_cleanse(key.data(),key.size());
    if(!cert || !private_key || X509_check_private_key(cert.get(),private_key.get())!=1)return false;
    wgtw::media::Config mc;mc.role=config_.role==Role::client?wgtw::media::Role::client:wgtw::media::Role::server;
    mc.peer_fingerprint=config_.peer_fingerprint;
    if(config_.role==Role::server && (config_.external_network || config_.relay_first)) {
        mc.require_cookie=true;
        const auto ip=relay_.address().to_v4().to_bytes();
        std::copy(ip.begin(),ip.end(),mc.cookie_peer.begin());
        mc.cookie_peer[4]=static_cast<std::uint8_t>(relay_.port()>>8);
        mc.cookie_peer[5]=static_cast<std::uint8_t>(relay_.port()&255);
    }
    if(config_.role==Role::server)std::swap(mc.inbound_ssrc,mc.outbound_ssrc);
    media_=std::make_unique<wgtw::media::MediaSession>(mc,cert.get(),private_key.get());
    return !media_->is_failed();
}
void SessionController::reset_listener() {
    if(closing_ || !config_.relay_first || config_.role!=Role::server)return;
    resetting_=true;
    phase_timer_.cancel();media_timer_.cancel();liveness_timer_.cancel();
    server_packets_.discard_pending(server_active_);
    if(server_active_)return; // Retain the active buffer and endpoint until completion.
    media_.reset();media_started_=false;resetting_=false;
    relay_={};state_=ControllerState::turn_ready;dtls_handshake_count_=0;
    notify("listening");
}
void SessionController::send_control(unsigned kind) {
    const std::array<std::byte,8> p{std::byte{255},std::byte{'W'},std::byte{'G'},std::byte{'T'},std::byte{'W'},std::byte{1},std::byte(kind),std::byte{0}};
    submit_application(p);
}
void SessionController::send_probe() {
    std::array<std::byte, 16> record{
        std::byte{255},std::byte{'W'},std::byte{'G'},std::byte{'T'},
        std::byte{'W'},std::byte{1},std::byte{4},std::byte{0}};
    const auto sequence=++probe_sequence_;
    const auto stamp=static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            Clock::now().time_since_epoch()).count());
    put_u32(record,8,sequence);
    put_u32(record,12,stamp);
    if (probe_.outstanding())
        return;
    if (submit_application(record) && probe_.issue(sequence,Clock::now())) {
        ++counters_.probes_sent;
    }
}
void SessionController::arm_liveness() {
    if(!config_.relay_first || closing_)return;
    liveness_timer_.expires_after(std::chrono::seconds(5));
    liveness_timer_.async_wait([this](asio::error_code ec){
        if(ec || closing_ || !media_ || !media_->is_ready())return;
        const auto now=Clock::now();
        if(probe_.expire(now,std::chrono::seconds(15))) {
            ++counters_.probe_misses;
        }
        if(now-last_authenticated_>=config_.idle_timeout) {
            if(config_.role==Role::server)reset_listener();else fail(FailureCategory::media_deadline);
            return;
        }
        if(config_.role==Role::client && !probe_.outstanding())send_probe();
        arm_liveness();
    });
}
void SessionController::arm_phase_timer(std::chrono::seconds duration) {
    phase_timer_.expires_after(duration);
    phase_timer_.async_wait([this](asio::error_code ec){if(!ec && !closing_){if(config_.relay_first && config_.role==Role::server)reset_listener();else fail(FailureCategory::media_deadline);}});
}
void SessionController::request_service() {
    if(closing_ || service_posted_)return;service_posted_=true;
    asio::post(io_,[this,guard=std::weak_ptr<int>(lifetime_guard_)]{
        if(guard.expired())return;service_posted_=false;if(!closing_)service();
    });
}
FailureCategory SessionController::transport_failure() const {
    using F=wgtw::turn::FailureCategory;
    switch(turn_->failure_category()) {
    case F::configuration:return FailureCategory::configuration;case F::connect:return FailureCategory::turn_connect;
    case F::allocation:return FailureCategory::turn_allocation;case F::channel:return FailureCategory::turn_channel;
    case F::refresh:return FailureCategory::turn_refresh;case F::send:return FailureCategory::turn_send;
    case F::receive:return FailureCategory::turn_receive;case F::expiry:return FailureCategory::turn_expiry;
    case F::none:return FailureCategory::turn_connect;
    }return FailureCategory::turn_connect;
}
void SessionController::service() {
    if(turn_) {
        turn_->pump();
        if(turn_->is_failed()){fail(transport_failure(),turn_->error_value());return;}
        if(state_==ControllerState::starting && turn_->is_ready()) {
            state_=ControllerState::turn_ready;relay_=*turn_->relay_endpoint();arm_phase_timer(std::chrono::seconds(60));
            notify("relay_ready "+relay_.address().to_string()+" "+std::to_string(relay_.port()));
            if(config_.relay_first)handle_command("start");
        }
    }
    if(local_)local_->pump();
    if(!media_started_)return;
    if(auto d=media_->next_deadline();d && Clock::now()>=*d)media_->handle_timeout(Clock::now());
    media_->advance();
    if(media_->is_failed() || media_->is_closed()) {
        auto reason=FailureCategory::media_handshake;
        switch(media_->failure()) {
        case wgtw::media::Failure::identity:case wgtw::media::Failure::missing_certificate:reason=FailureCategory::media_identity;break;
        case wgtw::media::Failure::profile:reason=FailureCategory::media_profile;break;
        case wgtw::media::Failure::deadline:reason=FailureCategory::media_deadline;break;
        default:break;
        }
        if(config_.relay_first && config_.role==Role::server)reset_listener();
        else fail(reason,static_cast<int>(media_->failure()));return;
    }
    if(media_->is_ready() && state_!=ControllerState::running) {
        state_=ControllerState::running;last_authenticated_=Clock::now();
        if(config_.relay_first)arm_liveness();
        notify("media_ready");
    }
    bool moved=false;
    if(turn_) {
        while(turn_->can_submit()) {
            auto p=media_->retrieve_outgoing();if(!p)break;
            if(turn_->submit(*p)!=wgtw::turn::SendResult::ok){fail(FailureCategory::turn_send);return;}moved=true;
        }
    } else {
        if (!server_active_ && !server_packets_.empty()) {
            server_active_ = true;
            launch_server_send();
        }
        while(server_queue_depth() < 64) {
            auto p=media_->retrieve_outgoing();if(!p)break;moved=true;
            if (!server_packets_.push(*p)) { fail(FailureCategory::media_io); return; }
            if (!server_active_) { server_active_=true; launch_server_send(); }
            server_queue_peak_=std::max(server_queue_peak_,server_queue_depth());
        }
    }
    arm_media_timer();
    if(moved)request_service(); // Resume an SSL WANT_WRITE after draining its bounded BIO.
}
void SessionController::arm_media_timer() {
    media_timer_.cancel();
    if(auto d=media_->next_deadline()) {
        media_timer_.expires_at(*d);
        media_timer_.async_wait([this](asio::error_code ec){if(!ec)request_service();});
    }
}
void SessionController::receive_media(std::span<const std::byte> p) {
    if(closing_ || p.empty() || p.size()>1200)return;
    auto first=std::to_integer<unsigned>(p[0]);
    if(first>=20 && first<=63) {
        if(config_.external_network || config_.relay_first) {
            if(!wgtw::media::valid_dtls_datagram(p)){++counters_.malformed_dtls_drops;return;}
            const auto now=Clock::now();
            if(now-dtls_window_>=std::chrono::seconds(1)){dtls_window_=now;dtls_window_count_=0;}
            if(dtls_window_count_>=64 || (state_!=ControllerState::running && dtls_handshake_count_>=256)){++counters_.dtls_budget_drops;return;}
            ++dtls_window_count_;
            if(state_!=ControllerState::running)++dtls_handshake_count_;
            if(!media_started_ && config_.role==Role::server &&
               (first!=22 || p.size()<25 || p[3]!=std::byte{0} || p[4]!=std::byte{0} || p[13]!=std::byte{1})) {
                ++counters_.malformed_dtls_drops;return;
            }
        }
        if(!media_started_) {
            if(config_.role!=Role::server)return;
            media_started_=true;phase_timer_.cancel();
            if(!media_->start()){fail(FailureCategory::media_handshake);return;}
        }
        media_->supply_incoming(p);request_service();
    } else if(first>=128 && first<=191 && state_==ControllerState::running) {
        if(auto plain=media_->unprotect_into(p, unprotect_storage_)) {
            last_authenticated_=Clock::now();
            if(config_.relay_first && !plain->empty() && (*plain)[0]==std::byte{255}) {
                if(plain->size()==8 && (*plain)[1]==std::byte{'W'} && (*plain)[2]==std::byte{'G'} &&
                   (*plain)[3]==std::byte{'T'} && (*plain)[4]==std::byte{'W'} && (*plain)[5]==std::byte{1} && (*plain)[7]==std::byte{0}) {
                    if((*plain)[6]==std::byte{1} && config_.role==Role::server)send_control(2);
                    else if((*plain)[6]==std::byte{3} && config_.role==Role::server)reset_listener();
                }
                else if(plain->size()==16 && (*plain)[1]==std::byte{'W'} && (*plain)[2]==std::byte{'G'} &&
                    (*plain)[3]==std::byte{'T'} && (*plain)[4]==std::byte{'W'} && (*plain)[5]==std::byte{1}) {
                    const auto sequence=get_u32(*plain,8);
                    if((*plain)[6]==std::byte{4} && config_.role==Role::server) {
                        std::array<std::byte,16> reply{};
                        std::copy(plain->begin(),plain->end(),reply.begin());
                        reply[6]=std::byte{5};
                        submit_application(reply);
                    } else if((*plain)[6]==std::byte{5} && config_.role==Role::client) {
                        if(const auto elapsed=probe_.accept(sequence,Clock::now())) {
                            counters_.probe_rtt_us=static_cast<std::uint64_t>(
                                std::chrono::duration_cast<std::chrono::microseconds>(
                                    *elapsed).count());
                            ++counters_.probe_replies;
                        } else {
                            ++counters_.stale_probe_replies;
                        }
                    }
                }
                return; // Reserved control namespace never reaches WireGuard.
            }
            ++counters_.app_received_from_relay;
            bool submitted=false;
            if(local_)submitted=local_->submit(*plain)==wgtw::udp::LocalDatagramPort::SendResult::ok;
            else if(sink_)submitted=sink_->submit_to_peer(*plain);
            if(!submitted)++counters_.busy_drops;
            else if(!local_)++application_counters_.delivered;
        }
    }
}
void SessionController::arm_server_receive() {
    ++server_operations_;
    server_socket_.async_receive_from(asio::buffer(server_rx_),server_from_,[this](asio::error_code ec,std::size_t n){
        --server_operations_;if(closing_)return;
        if(ec && ec!=asio::error::message_size){fail(FailureCategory::local_port_io,ec.value());return;}
        if(config_.relay_first && Clock::now()>=next_candidate_ && !media_ && !resetting_ && !ec && n>=25 && n<=1200 &&
           server_rx_[0]==std::byte{22} && server_rx_[3]==std::byte{0} && server_rx_[4]==std::byte{0} &&
           server_rx_[13]==std::byte{1} && net::peer_allowed(server_from_.address(),config_.external_network) &&
           wgtw::media::valid_dtls_datagram(std::span(server_rx_.data(),n))) {
            next_candidate_=Clock::now()+std::chrono::milliseconds(250);
            relay_=server_from_;
            if(!make_media()){fail(FailureCategory::configuration);return;}
            arm_phase_timer(std::chrono::seconds(10));
        }
        if(resetting_ || !media_ || server_from_!=relay_)++counters_.unknown_source_drops;
        else if(ec || !n || n>1200)++counters_.oversize_drops;
        else receive_media(std::span(server_rx_.data(),n));
        if(!closing_)arm_server_receive();
    });
}
void SessionController::launch_server_send() {
    ++server_operations_;++server_writes_started_;
    const auto packet = server_packets_.front();
    server_socket_.async_send_to(asio::buffer(packet.data(),packet.size()),relay_,[this](asio::error_code ec,std::size_t n){
        --server_operations_;const bool complete=!ec && n==server_packets_.front().size();
        server_packets_.pop(); server_active_=false;
        if(complete)++server_writes_completed_;
        if(closing_)return;
        if(resetting_){reset_listener();return;}
        if(!complete){fail(FailureCategory::local_port_io,ec.value());return;}request_service();
    });
}
bool SessionController::submit_application(std::span<const std::byte> p) {
    if(closing_ || state_!=ControllerState::running || (turn_ && !turn_->is_ready())){++counters_.pre_ready_drops;return false;}
    if(p.empty() || p.size()>1178){++counters_.oversize_drops;return false;}
    if(turn_?!turn_->can_submit():server_queue_depth() >= 64){++counters_.busy_drops;return false;}
    auto wire=media_->protect_into(p, protect_storage_);if(!wire){fail(FailureCategory::media_srtp);return false;}
    if(turn_) {
        if(turn_->submit(*wire)!=wgtw::turn::SendResult::ok){fail(FailureCategory::turn_send);return false;}
    } else {
        if (!server_packets_.push(*wire)) { fail(FailureCategory::media_io); return false; }
        if (!server_active_) { server_active_=true; launch_server_send(); }
        server_queue_peak_=std::max(server_queue_peak_,server_queue_depth());
    }
    ++counters_.app_sent_to_relay;return true;
}
bool SessionController::can_deliver_application() const {
    // Server lanes gate on their bounded downlink queue; client lanes gate on
    // the actual TURN allocation readiness and send capacity instead, so a
    // running client lane behind a full relay send queue is not handed work.
    return config_.integrated_application && !closing_ && !resetting_ &&
        state_==ControllerState::running &&
        (config_.role==Role::server ? server_queue_depth()<64
                                    : (turn_ && turn_->is_ready() && turn_->can_submit()));
}
bool SessionController::deliver_application(std::span<const std::byte> p) {
    // Integrated lanes: the embedded mux plane hands in one WG datagram. The
    // span is consumed synchronously, mirroring the UDP receive path above.
    if(p.empty() || p.size()>1178){++application_counters_.oversize_drops;return false;}
    if(!can_deliver_application() || !submit_application(p))return false;
    ++application_counters_.received;
    ++counters_.app_received_from_peer;
    return true;
}
bool SessionController::handle_command(std::string_view cmd) {
    if(closing_)return false;
    if(cmd=="stop"){stop();return true;}
    if(cmd=="status"){notify(status_line());return true;}
    if(cmd!="start" || config_.role!=Role::client || state_!=ControllerState::turn_ready || media_started_)return false;
    media_started_=true;phase_timer_.cancel();
    if(!media_->start()){fail(FailureCategory::media_handshake);return false;}request_service();return true;
}
void SessionController::stop() noexcept {
    if(closing_)return;
    if(config_.relay_first && config_.role==Role::client && state_==ControllerState::running) {
        try {send_control(3);} catch(...) {} // Best effort; authenticated idle expiry is authoritative.
    }
    closing_=true;
    if(!is_failed())state_=ControllerState::closing;
    try{phase_timer_.cancel();media_timer_.cancel();liveness_timer_.cancel();}catch(...){}
    if(local_)local_->close();
    if(turn_){turn_->set_wakeup_callback({});turn_->close();}
    if(media_)media_->close();
    server_packets_.discard_pending(server_active_);asio::error_code ec;server_socket_.close(ec);
    notify("closing");
}
bool SessionController::finish_shutdown(bool exhausted) {
    const bool done = shutdown_drained();
    if(done && exhausted && !is_failed())state_=ControllerState::closed;
    notify("closed drained="+std::to_string(done && exhausted)+" category="+failure_name(failure_category_)+" code="+std::to_string(error_value_));
    return done && exhausted;
}
bool SessionController::shutdown_drained() {
    if(turn_)turn_->pump();
    return closing_ && server_operations_==0 && !server_active_ &&
        (!local_ || (local_->operations()==0 && !local_->busy())) &&
        (!turn_ || (turn_->socket_closed() && !turn_->busy()));
}
std::optional<asio::ip::udp::endpoint> SessionController::relay_endpoint() const {return turn_?turn_->relay_endpoint():std::nullopt;}
wgtw::turn::Counters SessionController::transport_counters() const {return turn_?turn_->counters():wgtw::turn::Counters{};}
bool SessionController::pending_write() const {return (turn_ && turn_->busy()) || server_active_ || (local_ && local_->busy());}
std::string SessionController::status_line() const {
    const auto t=transport_counters();const auto& l=local_?local_->counters():application_counters_;
    std::ostringstream s;s<<"status state="<<state_name(state_)<<" app_in="<<counters_.app_received_from_peer
      <<" app_out="<<counters_.app_sent_to_relay<<" delivered="<<l.delivered<<" local_unknown="<<l.unknown_source_drops
      <<" local_oversize="<<l.oversize_drops<<" local_empty="<<l.empty_drops<<" busy_drops="<<counters_.busy_drops
      <<" pre_ready="<<counters_.pre_ready_drops<<" refreshes="<<t.refreshes<<" granted="<<(turn_?turn_->granted_lifetime():0)
      <<" binding_keepalives="<<t.binding_keepalives
      <<" queue_depth="<<(turn_?turn_->queue_depth():server_queue_depth())
      <<" queue_peak="<<(turn_?t.queue_peak:server_queue_peak_)
      <<" writes_started="<<(turn_?t.media_writes_started:server_writes_started_)
      <<" writes_completed="<<(turn_?t.send_completions:server_writes_completed_)
      <<" probes_sent="<<counters_.probes_sent<<" probe_replies="<<counters_.probe_replies
      <<" probe_misses="<<counters_.probe_misses<<" probe_rtt_us="<<counters_.probe_rtt_us
      <<" stale_probe_replies="<<counters_.stale_probe_replies
      <<" protected="<<(media_?media_->srtp_sent():0)<<" received="<<(media_?media_->srtp_received():0);
    s<<" relay_first="<<config_.relay_first<<" authenticated_age_ms="
      <<(last_authenticated_==Clock::time_point{}?-1:std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-last_authenticated_).count());
    s<<" outer_source="<<t.outer_source_rejects<<" turn_frame="<<t.frame_rejects
      <<" turn_peer="<<t.other_peer_rejects<<" media_unknown="<<counters_.unknown_source_drops
      <<" turn_in="<<(t.dtls_received+t.srtp_received)<<" channel="<<(turn_?turn_->channel_number():0)
      <<" malformed_dtls="<<counters_.malformed_dtls_drops<<" dtls_budget="<<counters_.dtls_budget_drops
      <<" cookie_issued="<<(media_?media_->cookies_issued():0)<<" cookie_verified="<<(media_?media_->cookies_verified():0)
      <<" cookie_rejected="<<(media_?media_->cookies_rejected():0);
    return s.str();
}
}
