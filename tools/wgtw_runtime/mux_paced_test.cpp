// Exercise the production FIFO, credit reservations and completion accounting.
#define main wgtw_mux_program_main
#include "parallel_mux.cpp"
#undef main

#include <cmath>
#include <chrono>
#include <poll.h>
#include <limits>
#include <thread>

#define CHECK(x) do { if(!(x)) throw std::runtime_error("line "+std::to_string(__LINE__)+": " #x); } while(false)

namespace {
struct MuxTest {
    using Status=MuxSocketIo::SendStatus;
    using Attempt=MuxSocketIo::SendAttempt;
    static constexpr std::size_t size=1000;
    static constexpr double charge=size+30;

    struct Fixture {
        asio::io_context io;
        udp::socket peer{io,{loopback,0}},first{io,{loopback,0}},second{io,{loopback,0}};
        Config config;
        Multiplexer mux;
        Fixture() : config(make_config()),mux(io,config) {
            first.non_blocking(true); second.non_blocking(true);
            CHECK(mux.command("up "+std::to_string(first.local_endpoint().port())));
            CHECK(mux.command("up "+std::to_string(second.local_endpoint().port())));
        }
        Config make_config() {
            Config result;
            result.peer=peer.local_endpoint().port();
            result.lanes={first.local_endpoint().port(),second.local_endpoint().port()};
            result.pace_kib=247;
            result.queue_packets=16;
            return result;
        }
    };

    static void offer(Multiplexer& mux,unsigned first,unsigned count) {
        for(unsigned n=first;n<first+count;++n) {
            std::array<char,size> data;
            data.fill(static_cast<char>(n));
            mux.core_.accept_paced(data.data(),data.size());
            data.fill('x'); // The FIFO must own its copy after caller reuse.
        }
    }
    static void credit(Multiplexer& mux,Clock::time_point now,double tokens) {
        for(auto& lane:mux.core_.lanes_) { lane.tokens=tokens; lane.refilled=now; }
    }
    static void near(double actual,double expected) { CHECK(std::abs(actual-expected)<.000001); }
    static void submit(Multiplexer& mux,std::size_t i) {
        const auto& item=mux.core_.paced_outbound_[i];
        CHECK(mux.socket_.send_to(asio::buffer(item.data,item.size),*item.destination)==item.size);
    }
    static unsigned receive(udp::socket& socket,const udp::endpoint& from) {
        pollfd ready{socket.native_handle(),POLLIN,0};
        CHECK(::poll(&ready,1,1000)==1 && (ready.revents&POLLIN));
        std::array<char,size+1> payload{};
        udp::endpoint sender;
        CHECK(socket.receive_from(asio::buffer(payload),sender)==size && sender==from);
        const auto value=static_cast<unsigned char>(payload[0]);
        for(std::size_t i=0;i<size;++i) CHECK(static_cast<unsigned char>(payload[i])==value);
        return value;
    }
    static void empty(udp::socket& socket) {
        std::array<char,size> payload;
        udp::endpoint sender;
        asio::error_code error;
        socket.receive_from(asio::buffer(payload),sender,0,error);
        CHECK(error==asio::error::would_block || error==asio::error::try_again);
    }
    static void retained(const Multiplexer& mux,unsigned first,unsigned count) {
        CHECK(mux.core_.pending_size_==count && mux.core_.pending_bytes_==count*size);
        for(unsigned n=0;n<count;++n) {
            const auto& item=mux.core_.pending_[(mux.core_.pending_head_+n)%mux.core_.pending_.size()];
            CHECK(item.size==size);
            CHECK(std::all_of(item.data.begin(),item.data.begin()+size,
                [&](char b){return b==static_cast<char>(first+n);}));
        }
    }
    static void prefix_and_credit() {
        Fixture fixture;
        auto& mux=fixture.mux;
        CHECK(mux.command("weight "+std::to_string(fixture.second.local_endpoint().port())+" 1"));
        offer(mux,0,6);
        retained(mux,0,6);
        const auto now=Clock::now();
        credit(mux,now,2*charge);
        auto wake=Clock::time_point::max();
        const auto count=mux.core_.stage_paced(now,32,wake);
        CHECK(count==4 && wake>now && wake!=Clock::time_point::max());
        // Repeated weighted entries cannot each spend the same lane's credit.
        CHECK(mux.core_.staged_[0].lane==&mux.core_.lanes_[0] && mux.core_.staged_[1].lane==&mux.core_.lanes_[1]);
        CHECK(mux.core_.staged_[2].lane==&mux.core_.lanes_[0] && mux.core_.staged_[3].lane==&mux.core_.lanes_[1]);
        for(std::size_t i=0;i<count;++i) {
            CHECK(mux.core_.paced_outbound_[i].data==mux.core_.pending_[i].data.data());
            CHECK(mux.core_.paced_outbound_[i].size==size);
        }
        for(const auto& lane:mux.core_.lanes_) near(lane.tokens,2*charge);
        unsigned calls=0;
        auto statuses=mux.send_staged_using(count,[&](std::size_t offset,std::size_t remaining) {
            if(calls++==0) { CHECK(offset==0 && remaining==4); submit(mux,0); submit(mux,1); return Attempt{2}; }
            CHECK(offset==2 && remaining==2); return Attempt{-1,EAGAIN};
        });
        CHECK(mux.finish_staged(count,statuses,now)==2);
        retained(mux,2,4);
        CHECK(mux.core_.pending_head_==2 && mux.metrics_.egress_packets==2 && mux.metrics_.egress_bytes==2*size);
        for(const auto& lane:mux.core_.lanes_) { near(lane.tokens,charge); CHECK(lane.sent==1 && lane.sent_bytes==size); }
        const auto retry=mux.core_.stage_paced(now,32,wake);
        CHECK(retry==2);
        calls=0;
        statuses=mux.send_staged_using(retry,[&](std::size_t offset,std::size_t remaining) {
            if(calls++==0) { CHECK(offset==0 && remaining==2); return Attempt{-1,EINVAL}; }
            CHECK(offset==1 && remaining==1); submit(mux,offset); return Attempt{1};
        });
        CHECK(mux.finish_staged(retry,statuses,now)==2);
        retained(mux,4,2);
        near(mux.core_.lanes_[0].tokens,charge); near(mux.core_.lanes_[1].tokens,0);
        CHECK(mux.core_.drops_[std::size_t(wgtw_mux::Drop::send)].second==1 && mux.metrics_.egress_packets==3);
        CHECK(mux.core_.stage_paced(now,32,wake)==1);
        submit(mux,0);
        statuses.fill(Status::accepted);
        CHECK(mux.finish_staged(1,statuses,now)==1);
        retained(mux,5,1);
        credit(mux,now,charge);
        CHECK(mux.core_.stage_paced(now,32,wake)==1);
        submit(mux,0);
        CHECK(mux.finish_staged(1,statuses,now)==1);
        retained(mux,6,0);
        CHECK(mux.metrics_.egress_packets==5 && mux.metrics_.egress_bytes==5*size);
        CHECK(mux.core_.lanes_[0].sent+mux.core_.lanes_[1].sent==5);
        // Exact datagrams 0,1,3,4,5 arrive once; hard-failed packet 2 never does.
        std::array<unsigned,6> seen{};
        for(std::size_t i=0;i<mux.core_.lanes_[0].sent;++i) ++seen.at(receive(fixture.first,mux.socket_.local_endpoint()));
        for(std::size_t i=0;i<mux.core_.lanes_[1].sent;++i) ++seen.at(receive(fixture.second,mux.socket_.local_endpoint()));
        CHECK(seen[2]==0);
        for(unsigned i: {0u,1u,3u,4u,5u}) CHECK(seen[i]==1);
        empty(fixture.first); empty(fixture.second);
        mux.stop(); fixture.io.run();
    }
    static void expiry() {
        Fixture fixture;
        auto& mux=fixture.mux;
        offer(mux,20,1);
        const auto now=Clock::now();
        auto wake=Clock::time_point::max();
        CHECK(mux.core_.stage_paced(now,32,wake)==1);
        const auto blocked=mux.send_staged_using(1,[](std::size_t,std::size_t){return Attempt{-1,EAGAIN};});
        CHECK(mux.finish_staged(1,blocked,now)==0);
        retained(mux,20,1);
        mux.core_.pending_[mux.core_.pending_head_].expires=Clock::now()-1us;
        const auto calls=mux.packet_io_->send_calls;
        mux.drain_pending();
        CHECK(mux.core_.pending_size_==0 && mux.core_.pending_bytes_==0 && mux.packet_io_->send_calls==calls);
        CHECK(mux.core_.drops_[std::size_t(wgtw_mux::Drop::expired)].second==1 && mux.metrics_.egress_packets==0);
        CHECK(mux.metrics_.event_size==1 && mux.metrics_.events[0].expired==1);
        empty(fixture.first); empty(fixture.second);
        mux.stop(); fixture.io.run();
    }
    static void deadline_between_attempts() {
        Fixture fixture;
        auto& mux=fixture.mux;
        offer(mux,50,2);
        const auto now=Clock::now();
        auto wake=Clock::time_point::max();
        credit(mux,now,mux.core_.burst_bytes());
        const auto staged=mux.core_.stage_paced(now,32,wake);
        CHECK(staged==2);
        unsigned calls=0,gates=0;
        const auto statuses=mux.send_staged_using(2,
            [&](std::size_t offset,std::size_t remaining) {
                CHECK(offset==0 && remaining==2); ++calls;
                submit(mux,0);
                // The accepted syscall consumed time; the next FIFO message
                // is expired before a second syscall may start.
                mux.core_.pending_[(mux.core_.pending_head_+1)%mux.core_.pending_.size()].expires=Clock::now()-1us;
                return Attempt{1};
            },[&](std::size_t offset) {
                ++gates;
                return Clock::now()<mux.core_.pending_[(mux.core_.pending_head_+offset)%mux.core_.pending_.size()].expires;
            });
        CHECK(calls==1 && gates==2);
        CHECK(statuses[0]==Status::accepted && statuses[1]==Status::blocked);
        CHECK(mux.finish_staged(2,statuses,Clock::now())==1);
        retained(mux,51,1);
        near(mux.core_.lanes_[0].tokens,mux.core_.burst_bytes()-charge);
        near(mux.core_.lanes_[1].tokens,mux.core_.burst_bytes());
        CHECK(mux.packet_io_->send_blocked==0);
        const auto attempts=mux.packet_io_->send_calls;
        mux.drain_pending();
        CHECK(mux.packet_io_->send_calls==attempts && mux.core_.pending_size_==0 && mux.core_.pending_bytes_==0);
        CHECK(mux.metrics_.egress_packets==1 && mux.core_.drops_[std::size_t(wgtw_mux::Drop::expired)].second==1);
        CHECK(mux.metrics_.event_size==1 && mux.metrics_.events[0].expired==1);
        std::uint64_t residences=0;
        for(auto count:mux.metrics_.residence_hist) residences+=count;
        CHECK(residences==2);
        CHECK(receive(fixture.first,mux.socket_.local_endpoint())==50);
        empty(fixture.first); empty(fixture.second);
        mux.stop(); fixture.io.run();
    }
    static void event_ring() {
        MuxMetrics metric;
        CHECK(metric.events.size()==16);
        for(unsigned i=0;i<17;++i) metric.event(1000*i,1,2);
        CHECK(metric.event_size==16 && metric.events_overwritten==1);
        CHECK(metric.events[metric.event_head].monotonic_us==1000);
        metric.event(16001,3,4); // Same millisecond coalesces the last deltas.
        CHECK(metric.event_size==16 && metric.events_overwritten==1);
        std::uint64_t kernel=0,expired=0;
        for(std::size_t i=0;i<metric.event_size;++i) {
            const auto& event=metric.events[(metric.event_head+i)%metric.events.size()];
            kernel+=event.kernel_drops; expired+=event.expired;
        }
        CHECK(kernel==19 && expired==36);
        const auto& last=metric.events[(metric.event_head+metric.event_size-1)%metric.events.size()];
        CHECK(last.monotonic_us==16000 && last.kernel_drops==4 && last.expired==6);
        metric.event(17000,0,0);
        CHECK(metric.event_size==16 && metric.events_overwritten==1);
    }
    static void retry_wait() {
        Fixture fixture;
        auto& mux=fixture.mux;
        offer(mux,60,1);
        const auto expires=mux.core_.pending_[mux.core_.pending_head_].expires;
        mux.backend_.socket_retry_due_=expires+1ms;
        const auto calls=mux.packet_io_->send_calls;
        // Ready intake may call drain again before the shared retry deadline.
        mux.drain_pending();
        mux.drain_pending();
        CHECK(mux.packet_io_->send_calls==calls && mux.core_.pending_size_==1);
        CHECK(mux.timer_due_==expires); // Expiry takes priority over retry.
        mux.core_.pending_[mux.core_.pending_head_].expires=Clock::now()-1us;
        mux.drain_pending();
        CHECK(mux.packet_io_->send_calls==calls && mux.core_.pending_size_==0);
        CHECK(mux.core_.drops_[std::size_t(wgtw_mux::Drop::expired)].second==1);
        empty(fixture.first); empty(fixture.second);
        mux.stop(); fixture.io.run();
    }
    static void byte_scheduler() {
        asio::io_context io;
        udp::socket peer{io,{loopback,0}}, first{io,{loopback,0}}, second{io,{loopback,0}};
        Config config;
        config.listen=55000;
        config.peer=peer.local_endpoint().port();
        config.lanes={first.local_endpoint().port(),second.local_endpoint().port()};
        config.pace_kib=0;
        config.burst_bytes=2000;
        Multiplexer mux(io,config);
        CHECK(mux.command("up "+std::to_string(first.local_endpoint().port())));
        CHECK(mux.command("up "+std::to_string(second.local_endpoint().port())));

        auto* first_lane=mux.core_.select_unpaced_lane(1178);
        auto* second_lane=mux.core_.select_unpaced_lane(1178);
        CHECK(first_lane && second_lane && first_lane != second_lane);
        CHECK(first_lane->scheduler_bytes==822 && second_lane->scheduler_bytes==822);

        // A small encrypted packet is served without waiting for a full
        // bulk-sized credit refill, while the next bulk packet moves lanes.
        auto* small_lane=mux.core_.select_unpaced_lane(100);
        CHECK(small_lane==first_lane && first_lane->scheduler_bytes==722);
        auto* next_bulk=mux.core_.select_unpaced_lane(1178);
        CHECK(next_bulk==first_lane || next_bulk==second_lane);
        CHECK(first_lane->scheduler_bytes<=2000 && second_lane->scheduler_bytes<=2000);

        mux.stop(); io.run();
    }
    static void paced_classes() {
        Fixture fixture;
        auto& mux=fixture.mux;
        std::array<char,1000> bulk{};
        std::array<char,100> small{};
        mux.core_.accept_paced(bulk.data(),bulk.size());
        mux.core_.accept_paced(small.data(),small.size());
        mux.core_.accept_paced(small.data(),small.size());
        const auto now=Clock::now();
        auto wake=Clock::time_point::max();
        CHECK(mux.core_.stage_paced(now,32,wake)==3);
        CHECK(!mux.core_.staged_[0].small && mux.core_.staged_[1].small && mux.core_.staged_[2].small);
        CHECK(mux.core_.staged_[1].lane==&mux.core_.lanes_[0] && mux.core_.staged_[2].lane==&mux.core_.lanes_[1]);
        mux.stop(); fixture.io.run();
    }
    static void paced_small_service() {
        Fixture fixture;
        auto& mux=fixture.mux;
        std::array<char,1000> bulk{};
        std::array<char,100> small{};
        mux.core_.accept_paced(bulk.data(),bulk.size());
        mux.core_.accept_paced(small.data(),small.size());
        mux.core_.accept_paced(small.data(),small.size());
        const auto now=Clock::now();
        credit(mux,now,130);
        auto wake=Clock::time_point::max();
        const auto staged=mux.core_.stage_paced(now,32,wake);
        CHECK(staged==2);
        CHECK(mux.core_.staged_[0].small && mux.core_.staged_[1].small);
        CHECK(mux.core_.pending_[mux.core_.pending_head_].size==100);
        auto statuses=mux.send_staged_using(2,[&](std::size_t offset,std::size_t) {
            submit(mux,offset);
            return Attempt{1};
        });
        CHECK(mux.finish_staged(2,statuses,now)==2);
        CHECK(mux.core_.pending_size_==1);
        CHECK(mux.core_.pending_[mux.core_.pending_head_].size==1000);
        mux.stop(); fixture.io.run();
    }
    static void down_and_shutdown() {
        {
            Fixture fixture;
            auto& mux=fixture.mux;
            offer(mux,30,2);
            const auto now=Clock::now();
            auto wake=Clock::time_point::max();
            CHECK(mux.core_.stage_paced(now,32,wake)==2 && mux.core_.staged_[0].lane==&mux.core_.lanes_[0]);
            const auto blocked=mux.send_staged_using(2,[](std::size_t,std::size_t){return Attempt{-1,EAGAIN};});
            CHECK(mux.finish_staged(2,blocked,now)==0);
            // The real command rebuilds scheduling and drains the retained
            // FIFO. The production drain is bounded by its 500 µs turn
            // budget: on a loaded or instrumented host it may yield before
            // delivering the retained suffix and hand it to its armed
            // continuation timer. The retained work stays owned; observe the
            // outcome through the real event loop instead of requiring one
            // synchronous turn to finish it.
            CHECK(mux.command("down "+std::to_string(fixture.first.local_endpoint().port())));
            const auto drain_deadline=Clock::now()+std::chrono::milliseconds(200);
            while(mux.core_.pending_size_ && Clock::now()<drain_deadline) {
                fixture.io.poll();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            CHECK(mux.core_.pending_size_==0 && mux.core_.lanes_[0].sent==0 && mux.core_.lanes_[1].sent==2);
            CHECK(receive(fixture.second,mux.socket_.local_endpoint())==30);
            CHECK(receive(fixture.second,mux.socket_.local_endpoint())==31);
            empty(fixture.first); empty(fixture.second);
            mux.stop(); fixture.io.run();
        }
        {
            Fixture fixture;
            auto& mux=fixture.mux;
            mux.start();
            offer(mux,40,2);
            mux.arm_timer(Clock::now());
            const auto calls=mux.packet_io_->send_calls;
            mux.stop(); fixture.io.run();
            CHECK(!mux.socket_.is_open() && !mux.input_.is_open() && !mux.timer_due_);
            CHECK(mux.packet_io_->send_calls==calls && mux.metrics_.egress_packets==0);
            empty(fixture.first); empty(fixture.second);
        }
    }
    static void status_bound() {
        asio::io_context io;
        Config config;
        config.peer=65000;
        config.pace_kib=247;
        for(unsigned short n=60000;n<60060;++n) config.lanes.push_back(n);
        Multiplexer mux(io,config);
        constexpr auto max=std::numeric_limits<std::uint64_t>::max();
        for(auto& lane:mux.core_.lanes_) {
            lane.active=true; lane.weight=4;
            lane.sent=lane.received=lane.sent_bytes=lane.received_bytes=max;
        }
        auto& metric=mux.metrics_;
        metric.peer_packets=metric.peer_bytes=metric.lane_packets=metric.lane_bytes=max;
        metric.socket_packets=metric.socket_bytes=metric.egress_packets=metric.egress_bytes=max;
        for(auto* bursts:{&metric.peer_bursts,&metric.lane_bursts})
            for(auto& burst:*bursts) burst.peak=max;
        metric.residence_hist.fill(max);
        for(auto* duration:{&metric.intake,&metric.forward,&metric.drain,&metric.timer_delay}) {
            duration->count=duration->total_us=duration->max_us=max;
            duration->hist.fill(max);
        }
        metric.receive_work_limit_hits=metric.drain_work_limit_hits=max;
        metric.receive_time_limit_hits=metric.drain_time_limit_hits=max;
        metric.events_overwritten=max;
        metric.event_size=metric.events.size();
        for(auto& event:metric.events) event={max,max,max};
        auto& socket=*mux.packet_io_;
        socket.receive_buffer_bytes=std::numeric_limits<int>::max(); socket.overflow_available=true;
        socket.kernel_drops=socket.receive_calls=socket.send_calls=max;
        socket.send_blocked=socket.send_partial=socket.send_hard_errors=socket.send_interrupted=max;
        socket.receive_batch_hist.fill(max);
        mux.immediate_send_calls_=mux.backend_.paced_send_calls_=max;
        for(auto& drop:mux.core_.drops_) drop.second=max;
        mux.core_.budget_waits_=max;
        mux.backend_.socket_waits_=max;
        mux.core_.max_residence_us_=max;
        mux.core_.pending_size_=1; // Keep the sampled head index valid for print only.
        mux.core_.pending_bytes_=mux.core_.peak_packets_=mux.core_.peak_bytes_=std::numeric_limits<std::size_t>::max();
        mux.core_.pending_[0].expires=Clock::now()+mux.core_.queue_age_limit();
        std::ostringstream output;
        struct Capture {
            std::streambuf* previous;
            explicit Capture(std::ostringstream& out):previous(std::cout.rdbuf(out.rdbuf())) {}
            ~Capture() { std::cout.rdbuf(previous); }
        };
        { Capture capture(output); mux.print_status(); }
        CHECK(output.str().size()<16384);
        std::cout<<"status_max_bytes="<<output.str().size()<<'\n';
        mux.stop(); io.run();
    }
    static void receive_failure() {
        Fixture fixture;
        fixture.mux.packet_io_.emplace(-1);
        bool caught=false;
        try { fixture.mux.forward(); }
        catch(const MuxIoFailure& failure) {
            caught=true;
            CHECK(std::string_view(failure.operation)=="receive" && failure.code==EBADF);
        }
        CHECK(caught);
        fixture.mux.stop(); fixture.io.run();
    }
    static void run() { prefix_and_credit(); expiry(); deadline_between_attempts(); retry_wait(); byte_scheduler(); paced_classes(); paced_small_service(); down_and_shutdown(); event_ring(); status_bound(); receive_failure(); }
};
}

int main() {
    // A real owned pipe keeps descriptor registration portable under CTest.
    int control[2];
    if(::pipe(control)!=0) return 1;
    const int saved=::dup(STDIN_FILENO);
    if(saved<0 || ::dup2(control[0],STDIN_FILENO)<0) return 1;
    ::close(control[0]);
    int result=0;
    try { MuxTest::run(); std::cout<<"PASS: paced reservations, class scheduling, partial suffix ownership/credit, byte scheduling, exact payloads, expiry, lane-down retry, cancelled shutdown\n"; }
    catch(const std::exception& error) { std::cerr<<error.what()<<'\n'; result=1; }
    ::dup2(saved,STDIN_FILENO); ::close(saved); ::close(control[1]);
    return result;
}
