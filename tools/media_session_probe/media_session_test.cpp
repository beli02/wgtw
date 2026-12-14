#include "test_identity.hpp"
#include "media/media_session.hpp"
#include "rtp/rtp_header.hpp"
#include "net/packet_queue.hpp"
#include <openssl/err.h>
#include <algorithm>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
using namespace wgtw::media;
using namespace wgtw::test;
#define REQUIRE(x) do { if (!(x)) throw std::runtime_error(std::string(__func__)+":"+std::to_string(__LINE__)+": " #x); } while (false)
using Bytes = std::vector<std::byte>;
Config configuration(Role role, const Identity& peer) {
    Config cfg;
    cfg.role = role;
    cfg.peer_fingerprint = peer.fingerprint;
    if (role == Role::server) std::swap(cfg.inbound_ssrc, cfg.outbound_ssrc);
    return cfg;
}
Bytes payload(std::size_t size) {
    Bytes out(size);
    for (std::size_t i=0;i<size;++i) out[i] = std::byte((i*17+31)&255);
    return out;
}
struct Pair {
    Identity a = generate_identity(), b = generate_identity();
    MediaSession client, server;
    explicit Pair(std::uint16_t sequence=0)
        : client([&]{auto c=configuration(Role::client,b);c.initial_sequence=sequence;return c;}(),a.cert.get(),a.key.get()),
          server(configuration(Role::server,a),b.cert.get(),b.key.get()) {}
};

// Independent OpenSSL endpoint for missing-certificate/profile and authenticated
// wrong-RTP-header scenarios. It is never linked into the application module.
class RawPeer {
public:
    RawPeer(Role role, const Identity& own, const Identity& peer,
            bool certificate=true, bool profile=true) : peer_(peer.fingerprint), role_(role) {
        ctx_=SSL_CTX_new(DTLS_method()); REQUIRE(ctx_);
        REQUIRE(SSL_CTX_set_min_proto_version(ctx_,DTLS1_2_VERSION)==1);
        SSL_CTX_set_options(ctx_,SSL_OP_NO_QUERY_MTU|SSL_OP_NO_TICKET|SSL_OP_NO_RENEGOTIATION);
        SSL_CTX_set_verify(ctx_,SSL_VERIFY_PEER|(role==Role::server?SSL_VERIFY_FAIL_IF_NO_PEER_CERT:0),verify);
        if(certificate) {
            REQUIRE(SSL_CTX_use_certificate(ctx_,own.cert.get())==1);
            REQUIRE(SSL_CTX_use_PrivateKey(ctx_,own.key.get())==1);
        }
        if(profile) REQUIRE(SSL_CTX_set_tlsext_use_srtp(ctx_,"SRTP_AES128_CM_SHA1_80")==0);
        ssl_=SSL_new(ctx_); REQUIRE(ssl_);
        REQUIRE(SSL_set_ex_data(ssl_,index(),this)==1);
        BIO* engine=nullptr;
        REQUIRE(BIO_new_bio_dgram_pair(&engine,32768,&wire_,32768)==1);
        SSL_set_bio(ssl_,engine,engine);
        REQUIRE(BIO_dgram_set_no_trunc(engine,1)==1);
        REQUIRE(BIO_dgram_set_no_trunc(wire_,1)==1);
        REQUIRE(SSL_set_mtu(ssl_,1200)>0);
        if(role==Role::client) SSL_set_connect_state(ssl_); else SSL_set_accept_state(ssl_);
    }
    ~RawPeer(){SSL_free(ssl_);BIO_free(wire_);SSL_CTX_free(ctx_);}
    bool start(){return advance();}
    bool advance(){
        if(ready_||failed_)return !failed_;
        ERR_clear_error();int n=SSL_do_handshake(ssl_);
        if(n==1){ready_=true;return true;}
        int error=SSL_get_error(ssl_,n);
        if(error==SSL_ERROR_WANT_READ||error==SSL_ERROR_WANT_WRITE)return true;
        failed_=true;return false;
    }
    bool is_ready()const{return ready_;}
    bool is_failed()const{return failed_;}
    SupplyResult supply_incoming(std::span<const std::byte> d){
        return BIO_write(wire_,d.data(),static_cast<int>(d.size()))==static_cast<int>(d.size())?
            SupplyResult::ok:SupplyResult::fatal;
    }
    std::optional<Bytes> retrieve_outgoing(){
        auto size=BIO_ctrl_pending(wire_);if(!size)return std::nullopt;
        REQUIRE(size<=1200);Bytes d(size);REQUIRE(BIO_read(wire_,d.data(),static_cast<int>(size))==static_cast<int>(size));return d;
    }
    std::optional<MediaSession::Clock::time_point> next_deadline()const {
        if(ready_||failed_)return std::nullopt;
        timeval t{};if(DTLSv1_get_timeout(ssl_,&t)<=0)return std::nullopt;
        return MediaSession::Clock::now()+std::chrono::seconds(t.tv_sec)+std::chrono::microseconds(t.tv_usec);
    }
    void handle_timeout(MediaSession::Clock::time_point){REQUIRE(DTLSv1_handle_timeout(ssl_)>=0);advance();}
    void send_application() {
        REQUIRE(ready_);
        const auto bytes=payload(5);
        REQUIRE(SSL_write(ssl_,bytes.data(),static_cast<int>(bytes.size()))==static_cast<int>(bytes.size()));
    }
    void send_close_notify() {
        REQUIRE(ready_);
        // The first shutdown call emits close_notify without waiting for a reply.
        REQUIRE(SSL_shutdown(ssl_)>=0);
    }
    Bytes authenticated_rtp(std::uint8_t pt,std::uint32_t ssrc,std::uint16_t seq) {
        std::array<unsigned char,60> material{};
        constexpr char label[]="EXTRACTOR-dtls_srtp";
        REQUIRE(SSL_export_keying_material(ssl_,material.data(),material.size(),label,sizeof(label)-1,nullptr,0,0)==1);
        std::array<unsigned char,30> key{};
        const bool client=role_==Role::client;
        std::copy_n(material.data()+(client?0:16),16,key.data());
        std::copy_n(material.data()+(client?32:46),14,key.data()+16);
        srtp_policy_t policy{};policy.ssrc.type=ssrc_specific;policy.ssrc.value=ssrc;
        srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtp);
        srtp_crypto_policy_set_aes_cm_128_hmac_sha1_80(&policy.rtcp);
        policy.key=key.data();policy.window_size=128;
        srtp_t context=nullptr;REQUIRE(srtp_create(&context,&policy)==srtp_err_status_ok);
        OPENSSL_cleanse(material.data(),material.size());OPENSSL_cleanse(key.data(),key.size());
        auto plain=wgtw::rtp::wrap_packet({pt,seq,0,ssrc},payload(5));
        int length=static_cast<int>(plain.size());plain.resize(plain.size()+SRTP_MAX_TRAILER_LEN);
        auto result=srtp_protect(context,plain.data(),&length);srtp_dealloc(context);
        REQUIRE(result==srtp_err_status_ok);plain.resize(static_cast<std::size_t>(length));return plain;
    }
private:
    static int index(){static int n=SSL_get_ex_new_index(0,nullptr,nullptr,nullptr,nullptr);return n;}
    static int verify(int,X509_STORE_CTX* store){
        auto* ssl=static_cast<SSL*>(X509_STORE_CTX_get_ex_data(store,SSL_get_ex_data_X509_STORE_CTX_idx()));
        auto* self=ssl?static_cast<RawPeer*>(SSL_get_ex_data(ssl,index())):nullptr;
        unsigned length=0;std::array<unsigned char,32> digest{};
        auto* cert=X509_STORE_CTX_get_current_cert(store);
        return self&&cert&&X509_STORE_CTX_get_error_depth(store)==0&&
            X509_digest(cert,EVP_sha256(),digest.data(),&length)==1&&length==32&&digest==self->peer_;
    }
    std::array<std::uint8_t,32> peer_;Role role_;
    SSL_CTX* ctx_=nullptr;SSL* ssl_=nullptr;BIO* wire_=nullptr;
    bool ready_=false,failed_=false;
};

// No extra transport queue: move at most 32 bounded datagrams per turn. Sleeping
// uses real steady time; passing future timestamps never simulates retransmits.
template<class A,class B> bool connect(A& a,B& b,bool drop_first=false) {
    REQUIRE(a.start());REQUIRE(b.start());
    const auto end=MediaSession::Clock::now()+std::chrono::seconds(12);
    while(MediaSession::Clock::now()<end) {
        // Handle an expired timer before SSL_do_handshake can service it itself.
        if(auto d=a.next_deadline();d&&*d<=MediaSession::Clock::now())a.handle_timeout(MediaSession::Clock::now());
        if(auto d=b.next_deadline();d&&*d<=MediaSession::Clock::now())b.handle_timeout(MediaSession::Clock::now());
        a.advance();b.advance();
        auto transfer=[&](auto& from,auto& to,bool can_drop){
            unsigned moved=0;
            while(auto packet=from.retrieve_outgoing()){
                REQUIRE(++moved<=32);REQUIRE(packet->size()<=1200);
                if(can_drop&&drop_first){drop_first=false;continue;}
                REQUIRE(to.supply_incoming(*packet)==SupplyResult::ok);
            }
        };
        transfer(a,b,true);transfer(b,a,false);
        a.advance();b.advance();
        if(a.is_failed()||b.is_failed())return false;
        if(a.is_ready()&&b.is_ready())return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    throw std::runtime_error("driver deadline exceeded; not an expected rejection");
}
void exchange(MediaSession& a,MediaSession& b,std::size_t size){
    auto p=payload(size);auto wire=a.protect(p);REQUIRE(wire);REQUIRE(wire->size()==size+22);
    auto out=b.unprotect(*wire);REQUIRE(out&&*out==p);
}
void happy(){
    Pair p;REQUIRE(connect(p.client,p.server));
    REQUIRE(p.client.negotiated_version()==DTLS1_2_VERSION);
    REQUIRE(p.server.negotiated_version()==DTLS1_2_VERSION);
    REQUIRE(p.client.negotiated_profile()==SRTP_AES128_CM_SHA1_80);
    REQUIRE(p.server.negotiated_profile()==SRTP_AES128_CM_SHA1_80);
    for(auto size:{1u,2u,1178u}){exchange(p.client,p.server,size);exchange(p.server,p.client,size);}
    REQUIRE(!p.client.protect(payload(1179)));REQUIRE(!p.client.protect({}));
    exchange(p.client,p.server,3);
}
void reusable_packets(){
    Pair p; REQUIRE(connect(p.client,p.server));
    // Exercise every word-alignment offset with guards around both views.
    for (std::size_t offset=0; offset<alignof(std::uint32_t); ++offset) {
        alignas(std::uint32_t) std::array<std::byte,MediaSession::kPacketStorage+8> send{}, receive{};
        send.fill(std::byte{0x5a}); receive.fill(std::byte{0x5a});
        const auto tx=std::span(send).subspan(4+offset,MediaSession::kPacketStorage);
        const auto rx=std::span(receive).subspan(4+offset,MediaSession::kPacketStorage);
        for (unsigned i=0; i<300; ++i) {
            const auto plain=payload(i%2 ? 1178 : 1);
            REQUIRE(!p.client.protect_into(plain,tx.first(plain.size())));
            // Exercise overlapping input/output, then copy ownership into a queue.
            std::copy(plain.begin(),plain.end(),tx.begin());
            auto wire=p.client.protect_into(tx.first(plain.size()),tx); REQUIRE(wire);
            REQUIRE(wire->data()==tx.data() && wire->size()==plain.size()+22);
            Bytes saved(wire->begin(),wire->end()),bad=saved; bad.back()^=std::byte{1};
            REQUIRE(!p.server.unprotect_into(saved,rx.first(saved.size()-1)));
            REQUIRE(!p.server.unprotect_into(bad,rx));
            auto decoded=p.server.unprotect_into(saved,rx); REQUIRE(decoded);
            REQUIRE(std::equal(decoded->begin(),decoded->end(),plain.begin(),plain.end()));
            REQUIRE(decoded->data()>=rx.data() && decoded->data()+decoded->size()<=rx.data()+rx.size());
            REQUIRE(!p.server.unprotect_into(saved,rx));
            REQUIRE(send.front()==std::byte{0x5a} && send.back()==std::byte{0x5a});
            REQUIRE(receive.front()==std::byte{0x5a} && receive.back()==std::byte{0x5a});
            // The existing owning API interoperates with the borrowed API.
            auto reply=p.server.protect(plain); REQUIRE(reply);
            auto result=p.client.unprotect_into(*reply,rx); REQUIRE(result);
            REQUIRE(std::equal(result->begin(),result->end(),plain.begin(),plain.end()));
            const auto guard=[](std::byte value){return value==std::byte{0x5a};};
            REQUIRE(std::all_of(send.data(),tx.data(),guard));
            REQUIRE(std::all_of(tx.data()+tx.size(),send.data()+send.size(),guard));
            REQUIRE(std::all_of(receive.data(),rx.data(),guard));
            REQUIRE(std::all_of(rx.data()+rx.size(),receive.data()+receive.size(),guard));
        }
    }
    wgtw::net::PacketQueue<1200,65> queue;
    std::array<std::byte,1200> packet{};
    REQUIRE(!queue.push({}));
    std::array<std::byte,1201> oversized{}; REQUIRE(!queue.push(oversized));
    for (unsigned wrap=0;wrap<4;++wrap) {
        for (unsigned i=0;i<65;++i) {
            std::fill(packet.begin(),packet.end(),std::byte(i)); REQUIRE(queue.push(packet));
            std::fill(packet.begin(),packet.end(),std::byte{255});
        }
        REQUIRE(!queue.push(packet)); const auto* active=queue.front().data();
        REQUIRE(queue.size()==65);
        if (wrap==3) {queue.discard_pending(true); REQUIRE(queue.size()==1);}
        const auto count=queue.size();
        for (std::size_t i=0;i<count;++i) {
            REQUIRE(queue.front().size()==1200);
            REQUIRE(std::all_of(queue.front().begin(),queue.front().end(),[&](auto b){return b==std::byte(i);}));
            if(i==0) REQUIRE(queue.front().data()==active);
            queue.pop();
        }
        REQUIRE(queue.empty());
    }
    REQUIRE(queue.push(packet)); queue.discard_pending(false); REQUIRE(queue.empty());
    for(unsigned i=0;i<64;++i) {
        packet.fill(std::byte(i)); REQUIRE(queue.push(packet));
    }
    for(unsigned i=0;i<32;++i) queue.pop();
    const auto* retained=queue.front().data();
    for(unsigned i=64;i<96;++i) {
        packet.fill(std::byte(i)); REQUIRE(queue.push(packet));
        REQUIRE(queue.front().data()==retained && queue.front().front()==std::byte{32});
    }
    for(unsigned i=32;i<96;++i) {
        REQUIRE(std::all_of(queue.front().begin(),queue.front().end(),[&](auto b){return b==std::byte(i);}));
        queue.pop();
    }
    REQUIRE(queue.empty());
}
void identity_failures(){
    auto a=generate_identity(),b=generate_identity(),wrong=generate_identity();
    for(bool wrong_server:{true,false}){
        MediaSession client(configuration(Role::client,wrong_server?wrong:b),a.cert.get(),a.key.get());
        MediaSession server(configuration(Role::server,wrong_server?a:wrong),b.cert.get(),b.key.get());
        REQUIRE(!connect(client,server));
        REQUIRE((wrong_server?client:server).failure()==Failure::identity);
        REQUIRE(!client.protect(payload(1)));REQUIRE(!server.protect(payload(1)));
    }
    for(auto dates:{std::pair{-3600L,-60L},std::pair{3600L,7200L}}){
        auto invalid=generate_identity(dates.first,dates.second);
        MediaSession client(configuration(Role::client,invalid),a.cert.get(),a.key.get());
        MediaSession server(configuration(Role::server,a),invalid.cert.get(),invalid.key.get());
        REQUIRE(!connect(client,server));REQUIRE(client.failure()==Failure::identity);
    }
    Config empty;MediaSession invalid(empty,a.cert.get(),a.key.get());
    REQUIRE(invalid.failure()==Failure::configuration);REQUIRE(!invalid.start());
    auto cfg=configuration(Role::client,b);cfg.payload_cap=1179;
    MediaSession large(cfg,a.cert.get(),a.key.get());REQUIRE(large.failure()==Failure::configuration);
    MediaSession server(configuration(Role::server,a),b.cert.get(),b.key.get());
    RawPeer anonymous(Role::client,a,b,false,true);
    REQUIRE(!connect(anonymous,server));REQUIRE(server.failure()==Failure::missing_certificate);
}
void no_profile(){
    auto a=generate_identity(),b=generate_identity();
    MediaSession client(configuration(Role::client,b),a.cert.get(),a.key.get());
    RawPeer server(Role::server,b,a,true,false);
    REQUIRE(!connect(client,server));REQUIRE(client.failure()==Failure::profile);
    REQUIRE(client.srtp_received()==0);REQUIRE(!client.protect(payload(1)));
}
void media_rejections(){
    Pair p;REQUIRE(connect(p.client,p.server));
    for(std::size_t offset:{2u,12u,24u}){
        auto wire=p.client.protect(payload(4));REQUIRE(wire);auto bad=*wire;
        REQUIRE(offset<bad.size());bad[offset]^=std::byte{1};
        auto drops=p.server.srtp_dropped();REQUIRE(!p.server.unprotect(bad));
        REQUIRE(p.server.srtp_dropped()==drops+1);
        auto recovered=p.server.unprotect(*wire);REQUIRE(recovered&&*recovered==payload(4));
        REQUIRE(!p.server.unprotect(*wire));
    }
    auto wire=p.client.protect(payload(4));REQUIRE(wire);
    for(std::size_t size=0;size<23;++size)REQUIRE(!p.server.unprotect(std::span(*wire).first(size)));
    auto short_packet=*wire;short_packet.pop_back();REQUIRE(!p.server.unprotect(short_packet));
    REQUIRE(!p.server.unprotect(payload(1201)));
    REQUIRE(p.server.unprotect(*wire)==std::optional<Bytes>(payload(4)));
    // Independently generated, genuinely authenticated wrong semantic headers.
    auto a=generate_identity(),b=generate_identity();
    MediaSession receiver(configuration(Role::server,a),b.cert.get(),b.key.get());
    RawPeer sender(Role::client,a,b);
    REQUIRE(connect(sender,receiver));
    auto cfg=configuration(Role::client,b);
    REQUIRE(!receiver.unprotect(sender.authenticated_rtp(99,cfg.outbound_ssrc,100)));
    REQUIRE(!receiver.unprotect(sender.authenticated_rtp(100,cfg.outbound_ssrc+1,101)));
    auto good=sender.authenticated_rtp(100,cfg.outbound_ssrc,100);
    REQUIRE(receiver.unprotect(good)==std::optional<Bytes>(payload(5)));
}
void wrap_and_rekey(){
    Pair p(65534);REQUIRE(connect(p.client,p.server));
    for(unsigned seq:{65534u,65535u,0u,1u}){
        auto wire=p.client.protect(payload(3));REQUIRE(wire);
        REQUIRE(((unsigned((*wire)[2])<<8)|unsigned((*wire)[3]))==seq);
        REQUIRE(p.server.unprotect(*wire)==std::optional<Bytes>(payload(3)));
    }
    auto stale=p.client.protect(payload(3));REQUIRE(stale);
    // Reuse the same long-lived identities, but create entirely fresh sessions.
    MediaSession client(configuration(Role::client,p.b),p.a.cert.get(),p.a.key.get());
    MediaSession server(configuration(Role::server,p.a),p.b.cert.get(),p.b.key.get());
    REQUIRE(connect(client,server));REQUIRE(!server.unprotect(*stale));exchange(client,server,3);
    exchange(p.client,p.server,3); // New sessions did not disrupt the old lease.
}
void timing_and_bounds(){
    Pair p;const auto began=MediaSession::Clock::now();
    REQUIRE(connect(p.client,p.server,true));
    REQUIRE(p.client.retransmissions()>0);
    REQUIRE(MediaSession::Clock::now()-began>=std::chrono::milliseconds(500));
    exchange(p.client,p.server,3);
    Pair blackhole;REQUIRE(blackhole.client.start());REQUIRE(blackhole.server.start());
    auto start=MediaSession::Clock::now();
    while(!blackhole.client.is_failed()||!blackhole.server.is_failed()){
        const auto now=MediaSession::Clock::now();
        REQUIRE(now-start<std::chrono::seconds(12));
        blackhole.client.handle_timeout(now);blackhole.server.handle_timeout(now);
        while(blackhole.client.retrieve_outgoing()){}while(blackhole.server.retrieve_outgoing()){}
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    REQUIRE(blackhole.client.failure()==Failure::deadline);
    REQUIRE(blackhole.server.failure()==Failure::deadline);
    REQUIRE(MediaSession::Clock::now()-start>=MediaSession::kHandshakeTimeout);
    Pair full;REQUIRE(full.client.start());REQUIRE(full.server.start());
    auto hello=full.client.retrieve_outgoing();REQUIRE(hello);
    unsigned accepted=0;
    for(unsigned i=0;i<10000;++i){
        auto result=full.server.supply_incoming(*hello);
        if(result==SupplyResult::dropped)break;
        REQUIRE(result==SupplyResult::ok);++accepted;
    }
    REQUIRE(accepted>0);REQUIRE(accepted<MediaSession::kBioCapacity/hello->size()+1);
    REQUIRE(full.server.dtls_dropped()>0);
    for(unsigned i=0;i<100;++i)REQUIRE(full.server.supply_incoming(*hello)==SupplyResult::dropped);
    REQUIRE(full.server.dtls_received()==accepted);
    REQUIRE(full.server.supply_incoming(payload(1201))==SupplyResult::dropped);
}
// Retain only bounded test metadata. No extra production queue is involved.
struct RecoveryTrace {
    Bytes last_client_flight;
    unsigned dropped = 0, ready_input = 0, renewed_output = 0;
    std::uint64_t retransmissions_at_drop = 0;
};
void recover_final_flight(Pair& p, RecoveryTrace& trace, bool stop_at_drop=false) {
    REQUIRE(p.client.start()); REQUIRE(p.server.start());
    const auto deadline=MediaSession::Clock::now()+std::chrono::seconds(12);
    while(MediaSession::Clock::now()<deadline) {
        for(auto* endpoint:{&p.client,&p.server}) {
            if(auto d=endpoint->next_deadline();d&&*d<=MediaSession::Clock::now())
                endpoint->handle_timeout(MediaSession::Clock::now());
            endpoint->advance();
        }
        unsigned moved=0;
        while(auto packet=p.client.retrieve_outgoing()) {
            REQUIRE(++moved<=32); REQUIRE(packet->size()<=1200);
            trace.last_client_flight=*packet;
            if(p.server.is_ready()) ++trace.ready_input;
            REQUIRE(p.server.supply_incoming(*packet)==SupplyResult::ok);
        }
        // Finish processing the client's flight before inspecting server output.
        p.server.advance();
        const bool drop_this_batch=p.server.is_ready() && trace.dropped==0;
        moved=0;
        while(auto packet=p.server.retrieve_outgoing()) {
            REQUIRE(++moved<=32); REQUIRE(packet->size()<=1200);
            if(drop_this_batch) {
                REQUIRE(p.server.is_ready()); REQUIRE(p.client.is_handshaking());
                ++trace.dropped;
                trace.retransmissions_at_drop=p.client.retransmissions();
            } else {
                if(trace.dropped>0) ++trace.renewed_output;
                REQUIRE(p.client.supply_incoming(*packet)==SupplyResult::ok);
            }
        }
        if(stop_at_drop && trace.dropped>0) return;
        p.client.advance(); p.server.advance();
        REQUIRE(!p.client.is_failed()); REQUIRE(!p.server.is_failed());
        if(p.client.is_ready() && p.server.is_ready()) {
            REQUIRE(trace.dropped>0);
            REQUIRE(trace.ready_input>0); REQUIRE(trace.renewed_output>0);
            REQUIRE(p.client.retransmissions()>trace.retransmissions_at_drop);
            REQUIRE(!trace.last_client_flight.empty());
            std::cout<<"recovery: dropped="<<trace.dropped<<" ready_input="<<trace.ready_input
                     <<" renewed_output="<<trace.renewed_output<<" client_retransmissions="
                     <<p.client.retransmissions()<<"\n";
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    throw std::runtime_error("final-flight recovery deadline exceeded");
}
void final_flight_recovery() {
    Pair p; RecoveryTrace trace; recover_final_flight(p,trace);
    REQUIRE(p.client.negotiated_version()==DTLS1_2_VERSION);
    REQUIRE(p.server.negotiated_version()==DTLS1_2_VERSION);
    REQUIRE(p.client.negotiated_profile()==SRTP_AES128_CM_SHA1_80);
    REQUIRE(p.server.negotiated_profile()==SRTP_AES128_CM_SHA1_80);
    for(auto size:{1u,2u,1178u}) {
        exchange(p.client,p.server,size); exchange(p.server,p.client,size);
    }
}
void late_handshake_datagram() {
    Pair p; RecoveryTrace trace; recover_final_flight(p,trace);
    auto accepted=p.client.protect(payload(5)); REQUIRE(accepted);
    REQUIRE(p.server.unprotect(*accepted)==std::optional<Bytes>(payload(5)));
    // Use a retained packet from THIS handshake, after accepting SRTP. If late
    // control handling recreates SRTP contexts, the replay below would pass.
    REQUIRE(p.server.supply_incoming(trace.last_client_flight)==SupplyResult::ok);
    p.server.advance();
    REQUIRE(p.server.is_ready()); REQUIRE(p.client.is_ready());
    REQUIRE(p.server.negotiated_profile()==SRTP_AES128_CM_SHA1_80);
    REQUIRE(p.client.negotiated_profile()==SRTP_AES128_CM_SHA1_80);
    const auto dropped=p.server.srtp_dropped();
    REQUIRE(!p.server.unprotect(*accepted)); REQUIRE(p.server.srtp_dropped()==dropped+1);
    auto next=p.client.protect(payload(5)); REQUIRE(next);
    REQUIRE(((unsigned((*next)[2])<<8)|unsigned((*next)[3]))==1);
    REQUIRE(p.server.unprotect(*next)==std::optional<Bytes>(payload(5)));
    exchange(p.server,p.client,5);
}
void ready_after_deadline() {
    Pair ready; REQUIRE(connect(ready.client,ready.server));
    Pair blackhole; REQUIRE(blackhole.client.start()); REQUIRE(blackhole.server.start());
    const auto began=MediaSession::Clock::now();
    while(!blackhole.client.is_failed() || !blackhole.server.is_failed()) {
        const auto now=MediaSession::Clock::now(); REQUIRE(now-began<std::chrono::seconds(12));
        blackhole.client.handle_timeout(now); blackhole.server.handle_timeout(now);
        while(blackhole.client.retrieve_outgoing()){} while(blackhole.server.retrieve_outgoing()){}
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    REQUIRE(blackhole.client.failure()==Failure::deadline);
    REQUIRE(blackhole.server.failure()==Failure::deadline);
    REQUIRE(MediaSession::Clock::now()-began>=MediaSession::kHandshakeTimeout);
    // Reuse the real blackhole wait: no second eleven-second sleep.
    ready.client.handle_timeout(MediaSession::Clock::now());
    ready.server.handle_timeout(MediaSession::Clock::now());
    ready.client.advance(); ready.server.advance();
    REQUIRE(ready.client.is_ready()); REQUIRE(ready.server.is_ready());
    exchange(ready.client,ready.server,100); exchange(ready.server,ready.client,100);
}
void dtls_app_data_and_close_notify() {
    for(auto role:{Role::client,Role::server}) {
        for(bool application:{true,false}) {
            auto a=generate_identity(),b=generate_identity();
            MediaSession receiver(configuration(role,b),a.cert.get(),a.key.get());
            RawPeer sender(role==Role::client?Role::server:Role::client,b,a);
            REQUIRE(connect(sender,receiver)); REQUIRE(receiver.is_ready());
            const auto delivered=receiver.srtp_received();
            if(application) sender.send_application(); else sender.send_close_notify();
            unsigned records=0;
            while(auto packet=sender.retrieve_outgoing()) {
                REQUIRE(++records<=32); REQUIRE(packet->size()<=1200);
                REQUIRE(receiver.supply_incoming(*packet)==SupplyResult::ok);
            }
            REQUIRE(records>0); receiver.advance();
            if(application) {
                REQUIRE(receiver.is_failed());
                REQUIRE(receiver.failure()==Failure::unexpected_application_data);
            } else {
                REQUIRE(receiver.is_closed()); REQUIRE(receiver.failure()==Failure::none);
            }
            REQUIRE(receiver.srtp_received()==delivered);
            REQUIRE(!receiver.protect(payload(5))); REQUIRE(!receiver.unprotect(payload(23)));
            REQUIRE(!receiver.next_deadline()); REQUIRE(!receiver.retrieve_outgoing());
            receiver.close(); receiver.close();
        }
    }
}
void bounded_input_saturation() {
    Pair p; RecoveryTrace trace; recover_final_flight(p,trace);
    unsigned accepted=0;
    for(unsigned i=0;i<10000;++i) {
        const auto result=p.server.supply_incoming(trace.last_client_flight);
        if(result==SupplyResult::dropped) break;
        REQUIRE(result==SupplyResult::ok); ++accepted;
    }
    REQUIRE(accepted>0);
    REQUIRE(accepted<=MediaSession::kBioCapacity/trace.last_client_flight.size());
    REQUIRE(p.server.dtls_dropped()>0);
    const auto received=p.server.dtls_received();
    for(unsigned i=0;i<100;++i)
        REQUIRE(p.server.supply_incoming(trace.last_client_flight)==SupplyResult::dropped);
    REQUIRE(p.server.dtls_received()==received);
    REQUIRE(p.server.supply_incoming(payload(1201))==SupplyResult::dropped);
    // Resume through the documented drive operation, not another incoming packet.
    p.server.advance(); REQUIRE(p.server.is_ready());
    REQUIRE(p.server.supply_incoming(trace.last_client_flight)==SupplyResult::ok);
    p.server.advance(); REQUIRE(p.server.is_ready());
    exchange(p.client,p.server,3); exchange(p.server,p.client,3);

    Pair closing; RecoveryTrace unfinished; recover_final_flight(closing,unfinished,true);
    REQUIRE(unfinished.dropped>0); REQUIRE(closing.server.is_ready());
    REQUIRE(closing.client.is_handshaking()); // Actually close DURING recovery.
    closing.client.close(); closing.server.close();
    closing.client.close(); closing.server.close();
    REQUIRE(closing.client.is_closed()); REQUIRE(closing.server.is_closed());
    REQUIRE(closing.client.supply_incoming(payload(1))==SupplyResult::fatal);
    REQUIRE(closing.server.supply_incoming(payload(1))==SupplyResult::fatal);
    REQUIRE(!closing.client.next_deadline()); REQUIRE(!closing.server.next_deadline());
    REQUIRE(!closing.client.retrieve_outgoing()); REQUIRE(!closing.server.retrieve_outgoing());
}

void lifetime(){
    Pair p;REQUIRE(!p.client.protect(payload(1)));REQUIRE(!p.client.unprotect(payload(23)));
    REQUIRE(!p.client.retrieve_outgoing());REQUIRE(p.client.dtls_sent()==0);
    REQUIRE(connect(p.client,p.server));
    p.client.close();p.client.close();REQUIRE(p.client.is_closed());
    REQUIRE(!p.client.start());REQUIRE(!p.client.protect(payload(1)));
    REQUIRE(!p.client.unprotect(payload(23)));
    REQUIRE(p.client.supply_incoming(payload(1))==SupplyResult::fatal);
    REQUIRE(!p.client.retrieve_outgoing());
    REQUIRE(p.server.protect(payload(1))); // Closing A does not shut down B's libSRTP.
    Pair during;REQUIRE(during.client.start());during.client.close();REQUIRE(!during.client.retrieve_outgoing());
    REQUIRE(!during.client.advance());
    for(unsigned i=0;i<20;++i){Pair temporary;temporary.client.close();}
    REQUIRE(p.server.protect(payload(1)));
    // Destroy a ready peer entirely while its counterpart retains live contexts.
    auto left=generate_identity(),right=generate_identity();
    MediaSession survivor(configuration(Role::server,left),right.cert.get(),right.key.get());
    auto retired=std::make_unique<MediaSession>(configuration(Role::client,right),left.cert.get(),left.key.get());
    REQUIRE(connect(*retired,survivor));retired.reset();
    REQUIRE(survivor.protect(payload(2)));
    auto a=generate_identity(),b=generate_identity();
    auto cfg=configuration(Role::client,b);
    auto owner=std::make_unique<MediaSession>(cfg,a.cert.get(),a.key.get());
    // SSL retains its references; the caller need not keep native handles alive.
    a.cert.reset();a.key.reset();REQUIRE(owner->start());owner.reset();
}
int main(int argc,char** argv){
    try{
        REQUIRE(argc==2);const std::string name=argv[1];
        if(name=="happy")happy();else if(name=="reusable_packets")reusable_packets();else if(name=="identity")identity_failures();
        else if(name=="profile")no_profile();else if(name=="media")media_rejections();
        else if(name=="rekey")wrap_and_rekey();else if(name=="timing")timing_and_bounds();
        else if(name=="final_flight")final_flight_recovery();
        else if(name=="late_handshake")late_handshake_datagram();
        else if(name=="ready_deadline")ready_after_deadline();
        else if(name=="dtls_app_close")dtls_app_data_and_close_notify();
        else if(name=="bounded_input")bounded_input_saturation();
        else if(name=="lifetime")lifetime();else throw std::runtime_error("unknown test case");
        std::cout<<"PASS: "<<name<<"\n";return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<"\n";return 1;}
}
