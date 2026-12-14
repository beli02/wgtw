#include "runtime_config.hpp"
#include "test_identity.hpp"
#include <algorithm>
#include <openssl/pem.h>
#include <rutil/Logger.hxx>
#include <fcntl.h>
#include <unistd.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace std::chrono_literals;
using Clock=std::chrono::steady_clock;
using Port=wgtw::udp::LocalDatagramPort;
using Bytes=std::vector<std::byte>;
#define REQUIRE(x) do{if(!(x))throw std::runtime_error(std::string(__func__)+":"+std::to_string(__LINE__)+": " #x);}while(false)
template<class Predicate>void await(asio::io_context& io,Predicate p,std::chrono::milliseconds duration=3000ms) {
    auto end=Clock::now()+duration;
    while(!p() && Clock::now()<end){io.restart();io.poll_one();std::this_thread::sleep_for(1ms);}REQUIRE(p());
}
void identity(const std::string& dir) {
    for(auto label:{"client","server","wrong"}) {
        auto id=wgtw::test::generate_identity();
        for(bool key:{false,true}) {
            std::string path=dir+"/"+label+(key?"_key.pem":"_cert.pem");
            int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);REQUIRE(fd>=0);
            FILE* f=::fdopen(fd,"w");REQUIRE(f);
            int ok=key?PEM_write_PrivateKey(f,id.key.get(),nullptr,nullptr,0,nullptr,nullptr):PEM_write_X509(f,id.cert.get());
            REQUIRE(::fclose(f)==0);REQUIRE(ok==1);
        }
        std::cout<<label<<" ";for(auto b:id.fingerprint)std::cout<<std::hex<<std::setw(2)<<std::setfill('0')<<unsigned(b);std::cout<<"\n";
    }
}
void local_port_test() {
    asio::io_context io;auto loop=asio::ip::make_address("127.0.0.1");
    asio::ip::udp::socket peer(io,{loop,0}),other(io,{loop,0}),reserve(io,{loop,0});
    auto listen=reserve.local_endpoint();reserve.close();
    Port invalid(io,{{asio::ip::make_address("0.0.0.0"),1234},peer.local_endpoint(),1178});REQUIRE(!invalid.start());
    Port port(io,{listen,peer.local_endpoint(),1178});REQUIRE(port.start());
    Bytes last;unsigned deliveries=0;port.set_receive_callback([&](std::span<const std::byte> p){last.assign(p.begin(),p.end());++deliveries;});
    Bytes small(7,std::byte{7}),large(1179,std::byte{9}),cap(1178,std::byte{8});
    other.send_to(asio::buffer(small),listen);await(io,[&]{return port.counters().unknown_source_drops==1;});REQUIRE(deliveries==0);
    peer.send_to(asio::buffer(large),listen);await(io,[&]{return port.counters().oversize_drops==1;});REQUIRE(deliveries==0);
    peer.send_to(asio::const_buffer(nullptr,0),listen);await(io,[&]{return port.counters().empty_drops==1;});
    peer.send_to(asio::buffer(cap),listen);await(io,[&]{return deliveries==1;});REQUIRE(last==cap);
    REQUIRE(port.submit(large)==Port::SendResult::over_cap);
    REQUIRE(port.submit(small)==Port::SendResult::ok);REQUIRE(port.operations()==2); // real RX + active TX
    REQUIRE(port.submit(cap)==Port::SendResult::ok);
    for (unsigned i=0;i<63;++i) {
        small[0]=std::byte(i);
        REQUIRE(port.submit(small)==Port::SendResult::ok);
    }
    REQUIRE(port.submit(small)==Port::SendResult::busy);
    await(io,[&]{port.pump();return port.counters().send_completions==65;});
    peer.non_blocking(true);std::array<std::byte,1200> buffer{};asio::ip::udp::endpoint from;asio::error_code ec;
    auto n=peer.receive_from(asio::buffer(buffer),from,0,ec);REQUIRE(!ec && n==small.size() && from==listen && buffer[0]==std::byte{7});
    n=peer.receive_from(asio::buffer(buffer),from,0,ec);REQUIRE(!ec && n==cap.size() && from==listen && std::equal(buffer.begin(),buffer.begin()+n,cap.begin()));
    for (unsigned i=0;i<63;++i) {
        n=peer.receive_from(asio::buffer(buffer),from,0,ec);
        REQUIRE(!ec && n==small.size() && from==listen && buffer[0]==std::byte(i));
    }
    // Reuse every storage slot across multiple wraps. Mutating the caller's
    // buffer before any completion must never overwrite queued or active data.
    for(unsigned cycle=0;cycle<3;++cycle) {
        const auto before=port.counters().send_completions;
        for(unsigned i=0;i<65;++i) {
            std::fill(cap.begin(),cap.end(),std::byte(i+cycle));
            REQUIRE(port.submit(cap)==Port::SendResult::ok);
        }
        REQUIRE(port.submit(cap)==Port::SendResult::busy);
        std::fill(cap.begin(),cap.end(),std::byte{255});
        await(io,[&]{port.pump();return port.counters().send_completions==before+65;});
        for(unsigned i=0;i<65;++i) {
            n=peer.receive_from(asio::buffer(buffer),from,0,ec);
            REQUIRE(!ec && n==cap.size() && from==listen);
            REQUIRE(std::all_of(buffer.begin(),buffer.begin()+n,[&](std::byte b){return b==std::byte(i+cycle);}));
        }
    }
    REQUIRE(port.submit(small)==Port::SendResult::ok);REQUIRE(port.operations()==2);
    REQUIRE(port.submit(small)==Port::SendResult::ok);
    port.close();port.close();io.restart();io.run_until(Clock::now()+2s);
    REQUIRE(io.stopped() && port.operations()==0 && !port.busy());REQUIRE(!port.start());
    REQUIRE(port.submit(small)==Port::SendResult::closed);
    std::cout<<"ok: raw UDP source/cap/busy checks, actual pending send close, exact source, cancellation drainage\n";
}
void controller_pending(const std::string& client_path,const std::string& server_path) {
    auto c=wgtw::runtime::parse_config_file(client_path,wgtw::runtime::Role::client);
    auto s=wgtw::runtime::parse_config_file(server_path,wgtw::runtime::Role::server);
    REQUIRE(c.error==wgtw::runtime::ParseError::ok && s.error==wgtw::runtime::ParseError::ok);
    asio::io_context io;
    wgtw::session::SessionController client(io,c.config);
    REQUIRE(client.start());await(io,[&]{return client.state()==wgtw::session::ControllerState::turn_ready;},20000ms);
    s.config.expected_relay_address=client.relay_endpoint()->address();s.config.expected_relay_port=client.relay_endpoint()->port();
    wgtw::session::SessionController server(io,s.config);REQUIRE(server.start());REQUIRE(client.handle_command("start"));
    await(io,[&]{return client.is_media_ready() && server.is_media_ready();},15000ms);
    await(io,[&]{return !client.pending_write() && !server.pending_write();});
    auto before=client.transport_counters();Bytes payload(100,std::byte{9});
    REQUIRE(client.submit_application(payload));
    auto deadline=Clock::now()+2s;
    while(client.transport_counters().media_writes_started==before.media_writes_started && Clock::now()<deadline){io.restart();io.poll_one();}
    REQUIRE(client.transport_counters().media_writes_started==before.media_writes_started+1);
    REQUIRE(client.transport_counters().send_completions==before.send_completions);
    REQUIRE(client.pending_write());
    auto protected_before=client.protected_payloads();
    for (unsigned i=0;i<64;++i) REQUIRE(client.submit_application(payload));
    REQUIRE(client.protected_payloads()==protected_before+64);
    REQUIRE(!client.submit_application(payload));
    REQUIRE(client.protected_payloads()==protected_before+64);
    client.stop();client.stop();server.stop();server.stop();io.restart();io.run_until(Clock::now()+20s);
    REQUIRE(io.stopped());REQUIRE(client.finish_shutdown(true));REQUIRE(server.finish_shutdown(true));
    REQUIRE(!client.is_failed() && !server.is_failed());REQUIRE(!client.start());
    REQUIRE(!client.submit_application(payload));
    std::cout<<"ok: controller closed with actual UDP write pending; complete callbacks drained, no restart/revival\n";
}
int main(int argc,char** argv) {
    resip::Log::setLevel(resip::Log::None);
    try {
        if(argc==3 && std::string_view(argv[1])=="identity")identity(argv[2]);
        else if(argc==3 && std::string_view(argv[1])=="direct_probe") {
            asio::io_context io;asio::ip::udp::socket socket(io,{asio::ip::make_address("127.0.0.1"),0});
            asio::error_code error;const char b='x';
            socket.send_to(asio::buffer(&b,1),{asio::ip::make_address("127.0.0.1"),static_cast<unsigned short>(std::stoi(argv[2]))},0,error);
            REQUIRE(error.value()==EACCES);std::cout<<"direct_denied\n";
        }
        else if(argc==2 && std::string_view(argv[1])=="local_port_unit")local_port_test();
        else if(argc==4 && std::string_view(argv[1])=="controller_pending")controller_pending(argv[2],argv[3]);
        else return 2;
        return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL: "<<e.what()<<"\n";return 3;}
}
