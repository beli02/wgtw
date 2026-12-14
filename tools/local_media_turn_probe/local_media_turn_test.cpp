// Real loopback coturn + mutually pinned DTLS-SRTP. No in-memory peer bypass.
#include "test_identity.hpp"
#include "media/media_session.hpp"
#include "turn/turn_transport.hpp"
#include <rutil/Logger.hxx>
#include <asio.hpp>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using namespace wgtw::media;
using namespace wgtw::test;
using Transport=wgtw::turn::TurnTransport;
using SendResult=wgtw::turn::SendResult;
using Bytes=std::vector<std::byte>;
using Clock=std::chrono::steady_clock;
using Endpoint=asio::ip::udp::endpoint;
#define REQUIRE(x) do { if (!(x)) throw std::runtime_error(std::string(__func__)+":"+std::to_string(__LINE__)+": " #x); } while(false)
Bytes payload(std::size_t size, unsigned seed=31) {
    Bytes out(size); for (std::size_t i=0;i<size;++i) out[i]=std::byte((i*17+seed)&255); return out;
}
Config media_config(Role role,const Identity& peer) {
    Config cfg; cfg.role=role;cfg.peer_fingerprint=peer.fingerprint;
    if (role==Role::server) std::swap(cfg.inbound_ssrc,cfg.outbound_ssrc);
    return cfg;
}

struct Fixture {
    asio::io_context io;
    Identity client_id=generate_identity(),server_id=generate_identity(),wrong_id=generate_identity();
    asio::ip::udp::socket server_socket{io,Endpoint(asio::ip::make_address("127.0.0.1"),0)};
    const Endpoint server_endpoint=server_socket.local_endpoint();
    Transport transport;
    std::unique_ptr<MediaSession> client,server;
    std::optional<Endpoint> relay;
    std::array<std::byte,1201> receive_buffer{};
    Endpoint sender;
    std::optional<Bytes> server_active,server_pending;
    Bytes last_client,last_server;
    std::uint64_t client_deliveries=0,server_deliveries=0,server_source_drops=0,server_size_drops=0;
    std::uint64_t server_send_started=0,server_send_completed=0,ready_server_inputs=0,renewed_outputs=0;
    std::size_t server_operations=0;
    bool closing=false,drained=false,drop_final=false,dropped_final=false;
    bool final_client_input=false,prepared_retry=false;
    std::uint64_t retries_at_drop=0;
    std::size_t held_preexisting_outputs=0;
    std::size_t dropped_packets=0;
    std::string io_failure;

    Fixture(wgtw::turn::Config cfg,bool wrong_server=false,bool wrong_client=false)
        : transport(io,[&]{cfg.server_peer_address=server_endpoint.address();cfg.server_peer_port=server_endpoint.port();return cfg;}()) {
        client=std::make_unique<MediaSession>(media_config(Role::client,wrong_server?wrong_id:server_id),client_id.cert.get(),client_id.key.get());
        server=std::make_unique<MediaSession>(media_config(Role::server,wrong_client?wrong_id:client_id),server_id.cert.get(),server_id.key.get());
        transport.set_receive_callback([this](std::span<const std::byte> d){deliver(*client,d,true);});
    }
    ~Fixture() {
        if (!drained) {
            try { if (!shutdown()) std::terminate(); }
            catch (...) { std::terminate(); }
        }
    }
    void deliver(MediaSession& media,std::span<const std::byte> d,bool to_client) {
        if (closing || d.empty() || d.size()>1200) return;
        const auto first=std::to_integer<unsigned>(d[0]);
        if (first>=20 && first<=63) {
            if(!to_client && drop_final && d.size()>=25 &&
               (first==20 || (first==22 && d[3]==std::byte{0} && d[4]==std::byte{0} &&
                (d[13]==std::byte{11} || d[13]==std::byte{16} || d[13]==std::byte{15}))))final_client_input=true;
            if (!to_client && dropped_final && media.is_ready()) ++ready_server_inputs;
            media.supply_incoming(d);
        } else if (first>=128 && first<=191) {
            if (auto plain=media.unprotect(d)) {
                if (to_client) {last_client=std::move(*plain);++client_deliveries;}
                else {last_server=std::move(*plain);++server_deliveries;}
            }
        }
    }
    void arm_receive() {
        ++server_operations;
        server_socket.async_receive_from(asio::buffer(receive_buffer),sender,[this](const asio::error_code& ec,std::size_t n){
            --server_operations;
            if (!closing) {
                if (ec && ec!=asio::error::message_size) io_failure="server receive error";
                else if (!relay || sender!=*relay) ++server_source_drops;
                else if (ec || n==0 || n>1200) ++server_size_drops;
                else deliver(*server,std::span(receive_buffer.data(),n),false);
                if (server_socket.is_open() && io_failure.empty()) arm_receive();
            }
        });
    }
    template<class Predicate> void await(Predicate done,std::chrono::milliseconds budget=5000ms) {
        auto deadline=Clock::now()+budget;
        while (!done() && Clock::now()<deadline) {
            step(); std::this_thread::sleep_for(1ms);
        }
        REQUIRE(done()); REQUIRE(io_failure.empty());
    }
    void settle(std::chrono::milliseconds duration=60ms) {
        auto end=Clock::now()+duration;
        while (Clock::now()<end) {step();std::this_thread::sleep_for(1ms);}
        REQUIRE(io_failure.empty());
    }
    void connect() {
        REQUIRE(transport.start());
        await([&]{return transport.is_ready() || transport.is_failed();},20000ms);
        REQUIRE(transport.is_ready());relay=transport.relay_endpoint();REQUIRE(relay);
        // Establish the fixed expected relay endpoint BEFORE reception begins.
        arm_receive();
    }
    void start_media() {REQUIRE(transport.is_ready());REQUIRE(client->start());REQUIRE(server->start());}
    void handshake() {
        start_media();
        await([&]{return (client->is_ready() && server->is_ready()) || client->is_failed() || server->is_failed();},15000ms);
        REQUIRE(client->is_ready());REQUIRE(server->is_ready());
        REQUIRE(client->negotiated_version()==DTLS1_2_VERSION);
        REQUIRE(server->negotiated_version()==DTLS1_2_VERSION);
        REQUIRE(client->negotiated_profile()==SRTP_AES128_CM_SHA1_80);
        REQUIRE(server->negotiated_profile()==SRTP_AES128_CM_SHA1_80);
        await([&]{return !transport.busy() && !server_active && !server_pending;});
    }
    void launch_server() {
        if (closing || !server_active) return;
        ++server_send_started;++server_operations;
        server_socket.async_send_to(asio::buffer(*server_active),*relay,[this](const asio::error_code& ec,std::size_t n){
            --server_operations;
            if (!ec && n==server_active->size()) ++server_send_completed;
            else if (!closing) io_failure="server send error";
            server_active.reset();
        });
    }
    bool enqueue_server(Bytes d) {
        if (closing || !relay || d.empty() || d.size()>1200 || server_pending) return false;
        if (server_active) server_pending=std::move(d);
        else {server_active=std::move(d);launch_server();}
        return true;
    }
    void step() {
        io.restart();io.poll_one(); // Bounded callback work per step.
        transport.pump();
        if (closing) return;
        if (transport.is_failed()) return;
        if(drop_final && final_client_input && !prepared_retry && server->is_handshaking()) {
            // Make the previously racy ordering deliberate: pause server
            // processing until a REAL client timer has queued a retry. This
            // stale retry must not make the post-drop recovery assertion pass.
            const auto before=client->retransmissions();const auto end=Clock::now()+5s;
            while(client->is_handshaking() && client->retransmissions()==before && Clock::now()<end) {
                if(auto deadline=client->next_deadline();deadline && Clock::now()>=*deadline)client->handle_timeout(Clock::now());
                std::this_thread::sleep_for(1ms);
            }
            REQUIRE(client->retransmissions()>before);prepared_retry=true;
        }
        for (auto* media:{client.get(),server.get()}) {
            // Service an expired timer BEFORE handshake/read processing, which
            // can itself consume the OpenSSL timeout and emit retransmissions.
            if (auto deadline=media->next_deadline();deadline && Clock::now()>=*deadline)
                media->handle_timeout(Clock::now());
            media->advance();
        }
        if (drop_final && !dropped_final && server->is_ready() && client->is_handshaking()) {
            // Remove the whole final flight before the first UDP send of it.
            while (auto packet=server->retrieve_outgoing()) {++dropped_packets;}
            REQUIRE(dropped_packets>0);
            dropped_final=true;retries_at_drop=client->retransmissions();
        }
        if(drop_final && dropped_final && client->is_handshaking() && client->retransmissions()<=retries_at_drop) {
            // Discard recovery caused by already-queued inputs as well; only a
            // newly timed post-drop retry is allowed to recover this scenario.
            while(auto packet=server->retrieve_outgoing())++held_preexisting_outputs;
        }
        if (transport.is_ready()) {
            while (transport.can_submit()) {
                auto out=client->retrieve_outgoing();if (!out) break;
                REQUIRE(transport.submit(*out)==SendResult::ok);
            }
        }
        if (!server_active && server_pending) {server_active=std::move(server_pending);server_pending.reset();launch_server();}
        while (relay && !server_pending) {
            auto out=server->retrieve_outgoing();if (!out) break;
            if (dropped_final && ready_server_inputs>0) ++renewed_outputs;
            REQUIRE(enqueue_server(std::move(*out)));
        }
    }
    SendResult send_application(bool from_client,std::span<const std::byte> plain) {
        auto& media=from_client?*client:*server;
        if (closing || !io_failure.empty() || !transport.is_ready() || !media.is_ready()) return SendResult::not_ready;
        if (plain.empty() || plain.size()>1178) return SendResult::over_cap;
        if (from_client?transport.busy():bool(server_active || server_pending)) return SendResult::in_flight;
        auto wire=media.protect(plain);REQUIRE(wire);REQUIRE(wire->size()==plain.size()+22);
        if (from_client) return transport.submit(*wire);
        return enqueue_server(std::move(*wire))?SendResult::ok:SendResult::failed;
    }
    void exchange(unsigned seed=31) {
        for (auto n:{1u,2u,1178u}) {
            const auto a=payload(n,seed),b=payload(n,seed+7);
            auto count=server_deliveries;REQUIRE(send_application(true,a)==SendResult::ok);
            await([&]{return server_deliveries==count+1 && !transport.busy();});REQUIRE(last_server==a);
            count=client_deliveries;REQUIRE(send_application(false,b)==SendResult::ok);
            await([&]{return client_deliveries==count+1 && !server_active;});REQUIRE(last_client==b);
        }
    }
    void start_real_pending_send() {
        await([&]{return !transport.busy();});
        auto writes=transport.counters().media_writes_started;
        auto completions=transport.counters().send_completions;
        REQUIRE(send_application(true,payload(7))==SendResult::ok);
        // Stop precisely after the library starts an actual async UDP write,
        // before polling its completion. No manufactured busy flag.
        io.restart();auto deadline=Clock::now()+2s;
        while (transport.counters().media_writes_started==writes && Clock::now()<deadline) io.poll_one();
        REQUIRE(transport.counters().media_writes_started==writes+1);
        REQUIRE(transport.counters().send_completions==completions);
        REQUIRE(transport.busy());
    }
    bool shutdown() {
        if (drained) return true;
        closing=true;
        transport.close();transport.close();client->close();server->close();
        server_pending.reset();asio::error_code ec;server_socket.close(ec);
        // run_until waits on all pending timers and socket operations, including
        // dependency Refresh(0)/cancellation. Owners remain alive throughout.
        io.restart();io.run_until(Clock::now()+20s);transport.pump();
        drained=io.stopped() && server_operations==0 && !server_active && !transport.busy() && transport.socket_closed();
        return drained;
    }
    void finish() {
        const auto delivered=client_deliveries+server_deliveries;
        REQUIRE(shutdown());
        REQUIRE(transport.is_closed());REQUIRE(!transport.start());
        REQUIRE(send_application(true,payload(1))==SendResult::not_ready);
        REQUIRE(transport.submit(payload(2))==SendResult::not_ready);
        io.restart();REQUIRE(io.poll()==0); // Additional assertion AFTER actual drainage.
        REQUIRE(client_deliveries+server_deliveries==delivered);
    }
};

void full_handshake(wgtw::turn::Config cfg) {
    Fixture f(cfg);f.connect();f.handshake();f.exchange();
    auto before=f.transport.counters().refreshes;
    REQUIRE(f.transport.refresh_allocation());REQUIRE(!f.transport.refresh_allocation());
    f.await([&]{return f.transport.counters().refreshes==before+1 || f.transport.is_failed();});
    REQUIRE(f.transport.is_ready());f.exchange(91);
    REQUIRE(f.client_deliveries==6 && f.server_deliveries==6);
    f.finish();std::cout<<"ok: exact 1/2/1178 bytes both ways, confirmed refresh, exact exchange afterward\n";
}
int wrong_password(wgtw::turn::Config cfg) {
    Fixture f(cfg);REQUIRE(f.transport.start());
    f.await([&]{return f.transport.is_failed() || f.transport.is_ready();},20000ms);
    const bool auth=f.transport.is_failed() && f.transport.authentication_rejected() &&
        !f.transport.has_allocation() && f.transport.failure_category()==wgtw::turn::FailureCategory::allocation;
    REQUIRE(auth);REQUIRE(f.client_deliveries==0 && f.server_deliveries==0);
    auto code=f.transport.error_value();f.finish();
    std::cout<<"ok: explicit allocation-auth rejection code="<<code<<"; no allocation/media; shutdown drained\n";
    return 1; // ONLY this confirmed outcome uses exit 1. All unrelated failures use 3.
}
void wrong_pin(wgtw::turn::Config cfg,bool server_pin) {
    Fixture f(cfg,server_pin,!server_pin);f.connect();f.start_media();
    auto& intended=server_pin?*f.client:*f.server;
    f.await([&]{return intended.is_failed();});
    REQUIRE(intended.failure()==Failure::identity);
    REQUIRE(f.client_deliveries==0 && f.server_deliveries==0);f.finish();
}
void lost_final_flight(wgtw::turn::Config cfg) {
    Fixture f(cfg);f.connect();f.drop_final=true;f.handshake();
    REQUIRE(f.dropped_final && f.dropped_packets>0);
    REQUIRE(f.prepared_retry && f.held_preexisting_outputs>0);
    REQUIRE(f.client->retransmissions()>f.retries_at_drop);
    REQUIRE(f.ready_server_inputs>0 && f.renewed_outputs>0);
    f.exchange();f.finish();
    std::cout<<"ok: dropped final-flight datagrams="<<f.dropped_packets<<"; real client retries="<<f.client->retransmissions()
             <<"; ready server inputs="<<f.ready_server_inputs<<"; renewed outputs="<<f.renewed_outputs<<"\n";
    std::cout<<"ok: held pre-existing recovery outputs="<<f.held_preexisting_outputs<<"; retries at initial drop="<<f.retries_at_drop<<"\n";
}
void untrusted_traffic(wgtw::turn::Config cfg) {
    Fixture f(cfg);f.connect();f.handshake();
    auto plain=payload(9);auto wire=f.client->protect(plain);REQUIRE(wire);
    auto tampered=*wire;tampered.back()^=std::byte{1};
    auto drops=f.server->srtp_dropped();
    REQUIRE(f.transport.submit(tampered)==SendResult::ok);
    f.await([&]{return f.server->srtp_dropped()==drops+1 && !f.transport.busy();});
    REQUIRE(f.server_deliveries==0);
    REQUIRE(f.transport.submit(*wire)==SendResult::ok);
    f.await([&]{return f.server_deliveries==1 && !f.transport.busy();});REQUIRE(f.last_server==plain);
    drops=f.server->srtp_dropped();REQUIRE(f.transport.submit(*wire)==SendResult::ok);
    f.await([&]{return f.server->srtp_dropped()==drops+1 && !f.transport.busy();});REQUIRE(f.server_deliveries==1);
    asio::ip::udp::socket other(f.io,Endpoint(asio::ip::make_address("127.0.0.1"),0));
    auto wrong_peer=f.server->protect(payload(5));REQUIRE(wrong_peer);
    const auto client_before=f.client_deliveries,other_drops=f.transport.counters().other_peer_rejects;
    other.send_to(asio::buffer(*wrong_peer),*f.relay);
    f.await([&]{return f.transport.counters().other_peer_rejects==other_drops+1;});
    REQUIRE(f.client_deliveries==client_before);
    auto server_before=f.server_deliveries,source_drops=f.server_source_drops;
    other.send_to(asio::buffer(*wire),f.server_endpoint);
    f.await([&]{return f.server_source_drops==source_drops+1;});REQUIRE(f.server_deliveries==server_before);
    REQUIRE(f.transport.server_peer_endpoint()==f.server_endpoint);REQUIRE(f.transport.relay_endpoint()==f.relay);
    // Unknown/oversized datagrams from the legitimate server source traverse TURN
    // but are rejected before the controller callback/SRTP parser.
    auto unknown=f.transport.counters().unknown_type_rejects;
    auto strange=payload(5,1);f.server_socket.send_to(asio::buffer(strange),*f.relay);
    f.await([&]{return f.transport.counters().unknown_type_rejects==unknown+1;});
    auto cap=f.transport.counters().inbound_size_rejects;auto oversized=payload(1201,128);
    f.server_socket.send_to(asio::buffer(oversized),*f.relay);
    f.await([&]{return f.transport.counters().inbound_size_rejects==cap+1;});
    REQUIRE(f.client_deliveries==client_before);f.exchange(57);f.finish();
    std::cout<<"ok: real tamper/replay drops, both unknown sources rejected, valid traffic recovered\n";
}
void admission_backpressure(wgtw::turn::Config cfg) {
    Fixture f(cfg);
    REQUIRE(f.send_application(true,payload(1))==SendResult::not_ready);
    REQUIRE(f.transport.submit(payload(3,128))==SendResult::not_ready);
    f.connect();f.settle();REQUIRE(f.client_deliveries==0 && f.server_deliveries==0);f.handshake();
    auto protected_before=f.client->srtp_sent();
    REQUIRE(f.send_application(true,payload(1179))==SendResult::over_cap);
    REQUIRE(f.client->srtp_sent()==protected_before);
    REQUIRE(f.transport.submit(payload(1201,128))==SendResult::over_cap);
    f.start_real_pending_send();protected_before=f.client->srtp_sent();
    REQUIRE(f.send_application(true,payload(6))==SendResult::in_flight);
    REQUIRE(f.client->srtp_sent()==protected_before);
    f.await([&]{return f.server_deliveries==1 && !f.transport.busy();});REQUIRE(f.last_server==payload(7));
    // Admit a burst without feeding more than one media write to reTurn.
    for (unsigned i=0;i<65;++i) {
        auto packet=f.client->protect(payload(4,i));
        REQUIRE(packet && f.transport.submit(*packet)==SendResult::ok);
    }
    auto overflow=f.client->protect(payload(4,65));
    REQUIRE(overflow && f.transport.submit(*overflow)==SendResult::in_flight);
    auto refreshes=f.transport.counters().refreshes;REQUIRE(f.transport.refresh_allocation());
    f.await([&]{return f.server_deliveries==66 && !f.transport.busy() && f.transport.counters().refreshes==refreshes+1;});
    REQUIRE(f.last_server==payload(4,64));f.settle();REQUIRE(f.server_deliveries==66);
    f.finish();std::cout<<"ok: bounded burst drained through TURN with interleaved refresh\n";
}
void shutdown_tests(wgtw::turn::Config cfg) {
    {
        Fixture f(cfg);f.connect();f.start_media();
        auto deadline=Clock::now()+2s;
        while (!f.transport.counters().media_writes_started && Clock::now()<deadline) f.step();
        REQUIRE(f.transport.counters().media_writes_started>0);
        REQUIRE(f.client->is_handshaking());REQUIRE(!f.server->is_ready());f.finish();
    }
    {
        Fixture f(cfg);f.connect();f.handshake();f.start_real_pending_send();f.finish();
        REQUIRE(f.transport.counters().send_completions>0);
    }
    {
        Fixture f(cfg);REQUIRE(f.transport.start());f.finish(); // Resolve/connect completions after close.
        REQUIRE(!f.transport.has_allocation());
    }
    std::cout<<"ok: unfinished handshake, real pending write and startup close; close twice, full callback drainage\n";
}

bool unsigned_number(std::string_view text,unsigned long long max,unsigned long long& out) {
    auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),out);
    return error==std::errc{} && end==text.data()+text.size() && out>0 && out<=max;
}
int main(int argc,char** argv) {
    resip::Log::setLevel(resip::Log::None);
    if (argc<2) return 2;
    const std::string mode=argv[1];
    const std::array<std::string_view,8> modes={"full_handshake","wrong_password","wrong_server_pin","wrong_client_pin",
        "lost_final_flight","untrusted_traffic","admission_backpressure","shutdown"};
    if (std::find(modes.begin(),modes.end(),mode)==modes.end()) return 2;
    wgtw::turn::Config cfg;
    for (int i=2;i<argc;++i) {
        std::string key=argv[i];if (i+1>=argc) return 2;std::string value=argv[++i];unsigned long long n=0;
        if (key=="--port") {if(!unsigned_number(value,65535,n))return 2;cfg.turn_port=static_cast<unsigned short>(n);}
        else if (key=="--lifetime") {if(!unsigned_number(value,std::numeric_limits<unsigned>::max(),n))return 2;cfg.allocate_lifetime=static_cast<unsigned>(n);}
        else if (key=="--cap") {if(!unsigned_number(value,1200,n))return 2;cfg.payload_cap=static_cast<std::size_t>(n);}
        else if (key=="--user") cfg.username=value;
        else if (key=="--pass") cfg.password=value;
        else if (key=="--realm") {if (value.empty())return 2;} // Realm is obtained from authenticated TURN challenge.
        else return 2;
    }
    try {
        if (mode=="full_handshake") full_handshake(cfg);
        else if (mode=="wrong_password") return wrong_password(cfg);
        else if (mode=="wrong_server_pin") wrong_pin(cfg,true);
        else if (mode=="wrong_client_pin") wrong_pin(cfg,false);
        else if (mode=="lost_final_flight") lost_final_flight(cfg);
        else if (mode=="untrusted_traffic") untrusted_traffic(cfg);
        else if (mode=="admission_backpressure") admission_backpressure(cfg);
        else shutdown_tests(cfg);
        std::cout<<"PASS: "<<mode<<"\n";return 0;
    } catch (const std::exception& error) {std::cerr<<"FAIL: "<<error.what()<<"\n";return 3;}
}
