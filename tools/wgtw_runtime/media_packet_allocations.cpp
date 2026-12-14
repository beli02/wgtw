// Lab probe: synthetic in-process SRTP exchange, no sockets or private inputs.
// Count C++ allocation requests after warmup, not dependency malloc calls.
#include "media/media_session.hpp"
#include "test_identity.hpp"
#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <new>
#include <stdexcept>
#include <string_view>

namespace { bool counting=false; std::uint64_t allocations=0; }
void* operator new(std::size_t size) {
    if(auto* p=std::malloc(size ? size : 1)) { if(counting) ++allocations; return p; }
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete(void* p,std::size_t) noexcept {std::free(p);}

int main(int argc,char** argv) {
    using namespace wgtw::media;
    try {
        if(argc!=2 || (std::string_view(argv[1])!="owning" && std::string_view(argv[1])!="reusable"))
            throw std::runtime_error("expected owning or reusable");
        const bool reusable=std::string_view(argv[1])=="reusable";
        auto a=wgtw::test::generate_identity(), b=wgtw::test::generate_identity();
        Config ca,cb;ca.peer_fingerprint=b.fingerprint; cb.peer_fingerprint=a.fingerprint;
        cb.role=Role::server;std::swap(cb.inbound_ssrc,cb.outbound_ssrc);
        MediaSession client(ca,a.cert.get(),a.key.get()),server(cb,b.cert.get(),b.key.get());
        if(!client.start() || !server.start()) throw std::runtime_error("start");
        for(unsigned i=0;i<1000 && (!client.is_ready() || !server.is_ready());++i) {
            client.advance();server.advance();
            while(auto p=client.retrieve_outgoing()) server.supply_incoming(*p);
            while(auto p=server.retrieve_outgoing()) client.supply_incoming(*p);
        }
        if(!client.is_ready() || !server.is_ready()) throw std::runtime_error("handshake");
        std::array<std::byte,1000> payload;
        std::array<std::byte,MediaSession::kPacketStorage> tx,rx;
        for(unsigned i=0;i<10032;++i) {
            std::fill(payload.begin(),payload.end(),std::byte(i%251));
            counting=i>=32;
            bool exact=false;
            if(reusable) {
                auto wire=client.protect_into(payload,tx);
                auto plain=wire ? server.unprotect_into(*wire,rx) : std::nullopt;
                exact=plain && std::equal(plain->begin(),plain->end(),payload.begin(),payload.end());
            } else {
                auto wire=client.protect(payload);
                auto plain=wire ? server.unprotect(*wire) : std::nullopt;
                exact=plain && std::equal(plain->begin(),plain->end(),payload.begin(),payload.end());
            }
            counting=false;
            if(!exact) throw std::runtime_error("payload mismatch");
        }
        std::cout<<"{\"mode\":\""<<argv[1]<<"\",\"exact_datagrams\":10000,\"cpp_allocation_requests\":"<<allocations<<"}\n";
    } catch(const std::exception& e) {counting=false;std::cerr<<e.what()<<'\n';return 1;}
}
