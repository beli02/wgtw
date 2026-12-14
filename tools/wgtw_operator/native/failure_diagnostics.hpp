#pragma once
#include <nlohmann/json.hpp>
#include <algorithm>
#include <chrono>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>

namespace wgtw::diagnostics {
using Json=nlohmann::json;
inline std::int64_t now_us() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
inline bool listed(std::string_view value,std::string_view list) {
    if(value.empty() || value.size()>64 || value.find_first_not_of("abcdefghijklmnopqrstuvwxyz_")!=value.npos) return false;
    const std::string needle=" "+std::string(value)+" ";
    return list.find(needle)!=list.npos;
}
inline std::string category(std::string_view value) {
    constexpr std::string_view known=" system internal allocation configuration none turn_connect turn_allocation turn_channel turn_refresh turn_send turn_receive turn_expiry media_handshake media_identity media_profile media_deadline media_srtp media_io local_port_bind local_port_io bootstrap input_file input_permission input_limit invalid_link identity provision credential_cooldown cancelled unsupported_transport external_relay_not_enabled relay_dns_not_enabled invalid_relay ";
    return listed(value,known)?std::string(value):"redacted";
}
inline std::string operation(std::string_view value) {
    constexpr std::string_view known=" setup control_read receive_wait receive timer event_loop ";
    return listed(value,known)?std::string(value):"redacted";
}
inline std::string reason(const Json& value) {
    if(!value.is_string()) return "unavailable";
    const auto text=value.get<std::string>();
    constexpr std::string_view known=" none mux_exited runtime_exited lane_start_failed all_lanes_failed lease_expired lease_replaced session_failed startup_interrupted control_pipe_unavailable bounded_status_output session_poll_failed child_read_failed waitpid_failed platform_input_failed atomic_open_failed atomic_fsync_failed atomic_rename_failed session_cleanup_failed invalid_lease_sequence invalid_lane_weights invalid_disabled_lanes ";
    return text.size()<=64 && listed(text,known)?text:"redacted";
}
struct Exit {
    int code=-1,signal=0;
    static Exit decode(int status) {
        return {WIFEXITED(status)?WEXITSTATUS(status):-1,WIFSIGNALED(status)?WTERMSIG(status):0};
    }
};
// Never retain arbitrary stderr. Only a fixed vocabulary plus bounded numbers
// can cross the child/supervisor/operator diagnostic boundary.
struct Terminal {
    Json fault;
    std::uint64_t unrecognized_lines=0;
    void observe(std::string_view line) {
        if(line.starts_with("status ") || line.starts_with('{') || line=="ready" ||
           line=="listening" || line=="media_ready" || line.starts_with("closed ")) return;
        const bool fatal=line.starts_with("fatal component=mux ");
        const bool failed=line.starts_with("failed ") || line.starts_with("bootstrap_failed ");
        if(!fatal && !failed) { ++unrecognized_lines; return; }
        if(!fault.is_null()) return; // Preserve the first terminal cause.
        Json parsed={{"category","redacted"},{"code",0}};
        if(fatal) parsed["operation"]="redacted";
        if(line.size()>256) { ++unrecognized_lines; return; }
        std::istringstream fields{std::string(line)};
        std::string field;
        while(fields>>field) {
            const auto split=field.find('=');
            if(split==field.npos) continue;
            const auto key=field.substr(0,split),value=field.substr(split+1);
            if(key=="category") parsed[key]=category(value);
            if(fatal && key=="operation") parsed[key]=operation(value);
            if(key=="code") {
                int number=0;std::istringstream numeric(value);char extra;
                if((numeric>>number) && !(numeric>>extra)) parsed[key]=number;
            }
        }
        parsed["monotonic_us"]=now_us();fault=std::move(parsed);
    }
    Json record(std::string_view component,int lane,int exit_code,int signal) const {
        Json result={{"component",component},{"lane",lane},{"exit_code",exit_code},
            {"signal",signal},{"unrecognized_lines",unrecognized_lines},{"monotonic_us",now_us()}};
        if(!fault.is_null()) result["fault"]=fault;
        return result;
    }
};
// Validate each line, rather than the combined read containing several lines.
// Retained partial storage is bounded even for an unterminated hostile stream.
struct Lines {
    std::string pending;
    template<class Callback> void append(std::string_view chunk,Callback callback) {
        while(!chunk.empty()) {
            const auto end=chunk.find('\n');
            const auto length=end==chunk.npos?chunk.size():end;
            if(length>16384-pending.size()) throw std::runtime_error("bounded_status_output");
            pending.append(chunk.substr(0,length));
            if(end==chunk.npos) return;
            callback(std::string_view(pending));pending.clear();chunk.remove_prefix(end+1);
        }
    }
};
inline Json server_record(const Json& response) {
    Json result={{"component","vps"},{"reason",reason(response.value("reason",Json()))},{"monotonic_us",now_us()}};
    for(const auto* key:{"drained","rule_removed"})
        if(response.contains(key) && response[key].is_boolean()) result[key]=response[key];
    result["children"]=Json::array();
    const auto children=response.find("child_diagnostics");
    if(children==response.end() || !children->is_array()) return result;
    for(const auto& child:*children) {
        if(result["children"].size()==61) break;
        if(!child.is_object()) continue;
        const auto actor=child.value("component",Json());
        if(!actor.is_string() || (actor!="mux" && actor!="runtime")) continue;
        Json clean={{"component",actor}};
        for(const auto* key:{"lane","exit_code","signal","unrecognized_lines","monotonic_us"}) {
            const auto n=child.find(key);
            if(n!=child.end() && n->is_number_integer()) clean[key]=*n;
        }
        const auto fault=child.find("fault");
        if(fault!=child.end() && fault->is_object()) {
            Json safe;
            const auto cat=fault->find("category");
            safe["category"]=cat!=fault->end() && cat->is_string()?category(cat->get<std::string>()):"redacted";
            if(fault->contains("operation") && (*fault)["operation"].is_string()) safe["operation"]=operation((*fault)["operation"].get<std::string>());
            if(fault->contains("code") && (*fault)["code"].is_number_integer()) safe["code"]=(*fault)["code"];
            clean["fault"]=safe;
        }
        result["children"].push_back(clean);
    }
    return result;
}
}
