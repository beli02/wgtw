#pragma once
#include "session/session_controller.hpp"
namespace wgtw::runtime {
using Role=wgtw::session::Role;
using Config=wgtw::session::Config;
enum class ParseError {ok,file,permission,syntax,unknown_key,duplicate_key,wrong_role,missing,invalid_value};
struct BootstrapConfig {
    std::string call_link_file;
    std::chrono::milliseconds budget{60000};
    std::string credential_pool_dir{};
    unsigned credential_pool_slot = 0;
};
struct ParseResult {ParseError error=ParseError::ok;Config config;std::optional<BootstrapConfig> bootstrap;};
ParseResult parse_config_file(const std::string&,Role);
inline Config to_session_config(const Config& c){return c;}
}
