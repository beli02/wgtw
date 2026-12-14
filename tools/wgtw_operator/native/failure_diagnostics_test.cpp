#include "failure_diagnostics.hpp"
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <unistd.h>
#define CHECK(x) do { if(!(x)) throw std::runtime_error("line "+std::to_string(__LINE__)+": " #x); } while(false)
using namespace wgtw::diagnostics;
int main() {
    try {
        Terminal terminal;Lines lines;
        const std::string fatal="fatal component=mux category=system operation=receive code=111";
        lines.append(fatal.substr(0,17),[&](auto line){terminal.observe(line);});
        CHECK(terminal.fault.is_null());
        lines.append(fatal.substr(17)+"\n",[&](auto line){terminal.observe(line);});
        CHECK(terminal.fault["code"]==111 && terminal.fault["operation"]=="receive");
        terminal.observe("fatal component=mux category=internal operation=timer code=9");
        CHECK(terminal.fault["code"]==111);
        Terminal hostile;
        hostile.observe("PRIVATE_TOKEN=synthetic-secret-example");
        hostile.observe("fatal component=mux category=synthetic_secret operation=synthetic_secret code=secret");
        CHECK(hostile.unrecognized_lines==1 && hostile.fault["category"]=="redacted");
        CHECK(hostile.fault.dump().find("synthetic_secret")==std::string::npos);
        CHECK(hostile.record("mux",-1,1,0).dump().find("PRIVATE_TOKEN")==std::string::npos);
        std::size_t count=0;
        Lines large;
        large.append(std::string(13782,'s'),[&](auto){++count;});
        large.append("\n"+std::string(4095,'t'),[&](auto line){CHECK(line.size()==13782);++count;});
        CHECK(count==1 && large.pending.size()==4095);
        bool bounded=false;
        try { large.append(std::string(16384,'x'),[](auto){}); } catch(const std::runtime_error&) {bounded=true;}
        CHECK(bounded && large.pending.size()==4095);
        Terminal runtime;runtime.observe("failed category=media_srtp code=7");
        CHECK(runtime.fault["category"]=="media_srtp" && runtime.fault["code"]==7);
        Json response={{"reason","mux_exited"},{"drained",false},{"rule_removed",true},
            {"secret","synthetic-secret-example"},{"child_diagnostics",Json::array()}};
        for(int i=0;i<80;++i) response["child_diagnostics"].push_back(terminal.record("mux",-1,1,0));
        auto safe=server_record(response);CHECK(safe["reason"]=="mux_exited" && safe["children"].size()==61);
        CHECK(safe.dump().find("synthetic-secret-example")==std::string::npos && safe.dump().size()<32768);
        response["reason"]="synthetic-secret-example";
        response["child_diagnostics"][0]["fault"]["category"]=Json::array();
        CHECK(server_record(response)["reason"]=="redacted");
        // Real child exit and signal evidence, using the production wait decoder.
        for(const bool signal:{false,true}) {
            const auto pid=::fork();CHECK(pid>=0);
            if(pid==0) { if(signal) ::raise(SIGKILL); ::_exit(7); }
            int status=0;CHECK(::waitpid(pid,&status,0)==pid);
            const auto ended=Exit::decode(status);
            CHECK(signal?(ended.signal==SIGKILL && ended.code==-1):(ended.signal==0 && ended.code==7));
        }
        std::cout<<"PASS: bounded terminal records, late/split lines, redaction, signals and exit codes\n";
    } catch(const std::exception& error) { std::cerr<<error.what()<<'\n';return 1; }
}
