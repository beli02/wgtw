#include "mux_socket_io.hpp"
#include <asio/io_context.hpp>
#include <iostream>
#include <stdexcept>
#include <string>
#include <poll.h>

#define CHECK(x) do {if(!(x)) throw std::runtime_error("line "+std::to_string(__LINE__)+": " #x);} while(false)
// Owned deterministic outcomes exercise the same suffix state machine used by
// sendmmsg, including failures that loopback UDP rarely produces naturally.
void send_outcomes() {
    MuxSocketIo io(-1);
    using Status=MuxSocketIo::SendStatus;
    using Attempt=MuxSocketIo::SendAttempt;
    std::array<unsigned,5> delivered{};
    unsigned calls=0;
    auto result=io.send_detailed_using(5,[&](std::size_t offset,std::size_t remaining) {
        ++calls;
        if(calls==1) {
            CHECK(offset==0 && remaining==5);
            ++delivered[0]; ++delivered[1];
            return Attempt{2};
        }
        CHECK(offset==2 && remaining==3);
        return Attempt{-1,EAGAIN};
    });
    CHECK(calls==2 && io.send_partial==1 && io.send_blocked==1);
    CHECK(result[0]==Status::accepted && result[1]==Status::accepted);
    for(unsigned i=2;i<5;++i) CHECK(result[i]==Status::blocked);
    // The owner retries only retained suffix entries. No accepted prefix is
    // offered again, and each exact datagram is accounted once.
    result=io.send_detailed_using(3,[&](std::size_t offset,std::size_t remaining) {
        CHECK(offset==0 && remaining==3);
        for(unsigned i=2;i<5;++i) ++delivered[i];
        return Attempt{3};
    });
    for(auto n:delivered) CHECK(n==1);
    for(unsigned i=0;i<3;++i) CHECK(result[i]==Status::accepted);
    CHECK(io.send_calls==3);
    for(const int transient : {EINTR,ENOBUFS,EWOULDBLOCK}) {
        unsigned attempts=0;
        result=io.send_detailed_using(32,[&](std::size_t offset,std::size_t remaining) {
            CHECK(offset==0 && remaining==32); ++attempts;
            return Attempt{-1,transient};
        });
        CHECK(attempts==1);
        for(auto status:result) CHECK(status==Status::blocked);
    }
    CHECK(io.send_interrupted==1 && io.send_blocked==3);
    calls=0;
    const auto prior_calls=io.send_calls,prior_blocked=io.send_blocked;
    const auto gated=io.send_detailed_using(4,[&](std::size_t offset,std::size_t remaining) {
        CHECK(offset==0 && remaining==4); ++calls; return Attempt{2};
    },[](std::size_t offset){return offset<2;});
    CHECK(calls==1 && io.send_calls==prior_calls+1 && io.send_blocked==prior_blocked);
    CHECK(gated[0]==Status::accepted && gated[1]==Status::accepted);
    CHECK(gated[2]==Status::blocked && gated[3]==Status::blocked);
    calls=0;
    result=io.send_detailed_using(3,[&](std::size_t offset,std::size_t remaining) {
        ++calls;
        if(offset==0) { CHECK(remaining==3); return Attempt{1}; }
        if(offset==1) { CHECK(remaining==2); return Attempt{-1,EINVAL}; }
        CHECK(offset==2 && remaining==1); return Attempt{1};
    });
    CHECK(calls==3 && result[0]==Status::accepted && result[1]==Status::failed && result[2]==Status::accepted);
    CHECK(io.send_hard_errors==1);
    calls=0;
    result=io.send_detailed_using(32,[&](std::size_t offset,std::size_t remaining) {
        CHECK(offset==calls && remaining==32-calls); ++calls;
        return Attempt{-1,EINVAL};
    });
    CHECK(calls==32); // Hard errors remain bounded by batch size.
    for(auto status:result) CHECK(status==Status::failed);
    calls=0;
    result=io.send_detailed_using(33,[&](std::size_t,std::size_t) { ++calls; return Attempt{1}; });
    CHECK(calls==0);
    for(auto status:result) CHECK(status==Status::failed);
    result=io.send_detailed_using(1,[&](std::size_t,std::size_t) { ++calls; return Attempt{0}; });
    CHECK(calls==1 && result[0]==Status::blocked);
}

int main() {
    try {
        send_outcomes();
        using asio::ip::udp;
        const auto loop=asio::ip::address_v4::loopback();
        asio::io_context context;
        udp::socket socket(context,{loop,0}),peer(context,{loop,0});
        socket.non_blocking(true); peer.non_blocking(true);
        socket.set_option(asio::socket_base::receive_buffer_size(1024*1024));
        MuxSocketIo io(socket.native_handle());
        auto readable=[](int fd) {
            pollfd pending{fd,POLLIN,0};
            CHECK(::poll(&pending,1,1000)==1 && (pending.revents&POLLIN));
        };
        CHECK(io.receive_buffer_bytes>0 && io.receive(32)==0);
        std::array<char,1178> payload;
        for(unsigned n=0;n<40;++n) {
            payload.fill(static_cast<char>(n));
            CHECK(peer.send_to(asio::buffer(payload),socket.local_endpoint())==payload.size());
        }
        CHECK(io.receive_batch_hist[0]==1);
        unsigned seen=0;
        while(seen<40) {
            readable(socket.native_handle());
            const auto count=io.receive(40-seen); CHECK(count>0 && count<=32);
            for(int i=0;i<count;++i) {
                const auto& item=io.received[static_cast<std::size_t>(i)];
                CHECK(!item.truncated && item.size==1178 && item.sender==peer.local_endpoint());
                CHECK(std::all_of(item.data.begin(),item.data.begin()+1178,[&](auto b){return b==static_cast<char>(seen);}));
                ++seen;
            }
        }
#ifdef WGTW_MUX_USE_MMSG
        CHECK(io.receive_calls==3); // Empty probe, then batches of 32 and 8.
#endif
        std::uint64_t histogram_packets=0,histogram_calls=0;
        for(std::size_t i=0;i<io.receive_batch_hist.size();++i) {
            histogram_calls+=io.receive_batch_hist[i];
            histogram_packets+=i*io.receive_batch_hist[i];
        }
        CHECK(histogram_packets==40 && histogram_calls==io.receive_calls);
        for(const auto size : {0u,1179u,2500u}) {
            std::array<char,2500> large{};
            peer.send_to(asio::buffer(large.data(),size),socket.local_endpoint());
            readable(socket.native_handle());
            CHECK(io.receive(32)==1);
            CHECK(io.received[0].size==0 || io.received[0].truncated);
        }
        const auto destination=peer.local_endpoint();
        const udp::endpoint incompatible(asio::ip::address_v6::loopback(),destination.port());
        const std::array<MuxSocketIo::Outgoing,3> packets{{
            {"one",3,&destination},{"bad",3,&incompatible},{"two",3,&destination}}};
        const auto accepted=io.send(packets);
        CHECK(accepted[0] && !accepted[1] && accepted[2]);
        std::array<char,10> data{}; udp::endpoint from;
        readable(peer.native_handle());
        CHECK(peer.receive_from(asio::buffer(data),from)==3 && std::string_view(data.data(),3)=="one");
        CHECK(from==socket.local_endpoint());
        readable(peer.native_handle());
        CHECK(peer.receive_from(asio::buffer(data),from)==3 && std::string_view(data.data(),3)=="two");
        asio::error_code error; peer.receive_from(asio::buffer(data),from,0,error);
        CHECK(error==asio::error::would_block || error==asio::error::try_again);
        CHECK(io.send_calls==3); // Prefix, bad destination, suffix: never resend prefix.
        std::array<std::array<char,16>,32> batch_data{};
        std::array<MuxSocketIo::Outgoing,32> batch{};
        for(std::size_t i=0;i<batch.size();++i) {
            batch_data[i].fill(static_cast<char>(i));
            batch[i]={batch_data[i].data(),batch_data[i].size(),&destination};
        }
        const auto calls_before=io.send_calls;
        const auto batch_result=io.send_detailed(batch);
        for(auto status:batch_result) CHECK(status==MuxSocketIo::SendStatus::accepted);
#ifdef WGTW_MUX_USE_MMSG
        CHECK(io.send_calls-calls_before==1);
#else
        CHECK(io.send_calls-calls_before==32);
#endif
        for(std::size_t i=0;i<batch.size();++i) {
            std::array<char,16> actual{};
            readable(peer.native_handle());
            CHECK(peer.receive_from(asio::buffer(actual),from)==actual.size());
            CHECK(from==socket.local_endpoint() && actual==batch_data[i]);
        }
        const auto calls_after=io.send_calls;
        io.send_detailed({});
        CHECK(io.send_calls==calls_after);
        peer.receive_from(asio::buffer(data),from,0,error);
        CHECK(error==asio::error::would_block || error==asio::error::try_again);
        std::cout<<"PASS: exact batches/histograms, truncation, partial/EAGAIN/EINTR/ENOBUFS recovery, bounded errors, no duplicate prefix\n";
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
