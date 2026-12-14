// Compile and exercise the actual supervisor's pipe/terminal collector.
// No supervise(), root controller, service, network or configuration calls.
#include "vps_session.cpp"
#include <iostream>
#include <thread>
#define CHECK(x) do { if(!(x)) throw std::runtime_error("line "+std::to_string(__LINE__)+": " #x); } while(false)
int main() {
    using namespace wgtw::vps;
    try {
        std::signal(SIGPIPE,SIG_IGN);
        Lane child({"/bin/sh","-c","printf 'fatal component=mux category=system operation=receive code=111'; exit 7"},std::nullopt);
        const auto deadline=Clock::now()+std::chrono::seconds(3);
        while(Clock::now()<deadline && (!child.process.exited() || child.process.output_fd()>=0)) {
            poll_child(child,[](auto){});std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(child.process.exited() && child.process.status()==7 && child.process.termination_signal()==0);
        CHECK(child.diagnostic.fault["operation"]=="receive" && child.diagnostic.fault["code"]==111);
        const auto report=child.diagnostic.record("mux",-1,child.process.status(),child.process.termination_signal());
        CHECK(report["exit_code"]==7 && report["fault"]["category"]=="system");
        Lane killed({"/bin/sh","-c","kill -TERM $$"},std::nullopt);
        while(!killed.process.exited() && Clock::now()<deadline) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        CHECK(killed.process.exited() && killed.process.termination_signal()==SIGTERM && killed.process.status()==-1);
        Lane unknown({"/usr/bin/printf","%s\n","synthetic-private-token=never-log-this"},std::nullopt);
        while(Clock::now()<deadline && (!unknown.process.exited() || unknown.process.output_fd()>=0)) {
            poll_child(unknown,[](auto){});std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        CHECK(unknown.diagnostic.unrecognized_lines==1);
        CHECK(unknown.diagnostic.record("runtime",0,0,0).dump().find("never-log-this")==std::string::npos);
        std::cout<<"PASS: production supervisor retains final partial fatal, code/signal and sanitized evidence\n";
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
