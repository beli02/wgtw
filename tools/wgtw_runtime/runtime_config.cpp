#include "runtime_config.hpp"
#include "protected_file.hpp"
#include "net/endpoint_policy.hpp"
#include <algorithm>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace wgtw::runtime {
namespace {
std::string trim(std::string s){auto a=s.find_first_not_of(" \t\r");if(a==s.npos)return {};return s.substr(a,s.find_last_not_of(" \t\r")-a+1);}
bool number(const std::string& s,unsigned long long max,unsigned long long& v){auto [p,e]=std::from_chars(s.data(),s.data()+s.size(),v);return e==std::errc{} && p==s.data()+s.size() && v>0 && v<=max;}
bool address(const std::string& s,asio::ip::address& a,bool external,bool bind=false){return net::parse_address(s,a,external,bind);}
int hex(char c){if(c>='0' && c<='9')return c-'0';if(c>='a' && c<='f')return c-'a'+10;if(c>='A' && c<='F')return c-'A'+10;return -1;}
}
ParseResult parse_config_file(const std::string& path,Role role) {
    ParseResult r;r.config.role=role;auto reject=[&](ParseError e){r.error=e;return r;};
    auto file=read_private_file(path,16384);
    if(file.error!=FileError::none)return reject(file.error==FileError::permission?ParseError::permission:ParseError::file);
    auto data=std::move(file.data);
    const std::set<std::string> common={"cert_pem_path","key_pem_path","peer_fingerprint","local_bind_port","wg_peer_port","network_mode","relay_first","route_handshake"};
    const std::set<std::string> client={"turn_host","turn_port","turn_username","turn_password","allocate_lifetime","server_media_address","server_media_port","vk_call_link_file","vk_setup_timeout_ms","turn_bind_address","credential_pool_dir","credential_pool_slot"};
    const std::set<std::string> server={"server_media_bind_address","server_media_bind_port","expected_relay_address","expected_relay_port"};
    const auto& own=role==Role::client?client:server;const auto& other=role==Role::client?server:client;
    std::map<std::string,std::string> values;std::istringstream input(data);std::string line;
    while(std::getline(input,line)) {
        if(line.size()>2048 || line.find('\0')!=line.npos)return reject(ParseError::syntax);
        line=trim(line);if(line.empty() || line[0]=='#')continue;
        auto equal=line.find('=');if(equal==line.npos)return reject(ParseError::syntax);
        auto k=trim(line.substr(0,equal)),v=trim(line.substr(equal+1));
        if(k.empty() || v.empty() || v.size()>1024)return reject(ParseError::syntax);
        if(!common.count(k) && !own.count(k))return reject(other.count(k)?ParseError::wrong_role:ParseError::unknown_key);
        if(!values.emplace(k,v).second)return reject(ParseError::duplicate_key);
    }
    for(auto& k:common)if(k!="network_mode" && k!="relay_first" && k!="route_handshake" && !values.count(k))return reject(ParseError::missing);
    if(values.count("network_mode")) {
        if(values["network_mode"]!="local" && values["network_mode"]!="external")return reject(ParseError::invalid_value);
        r.config.external_network=values["network_mode"]=="external";
        if(r.config.external_network)r.config.turn_bind_address=asio::ip::address_v4::any();
    }
    if(values.contains("relay_first")) {
        if(values["relay_first"]!="on" && values["relay_first"]!="off")return reject(ParseError::invalid_value);
        r.config.relay_first=values["relay_first"]=="on";
    }
    if(values.contains("route_handshake")) {
        if(values["route_handshake"]!="on" && values["route_handshake"]!="off")return reject(ParseError::invalid_value);
        r.config.route_handshake=values["route_handshake"]=="on";
        if(r.config.route_handshake && !r.config.external_network)return reject(ParseError::invalid_value);
    }
    if(role==Role::client) {
        for(auto k:{"server_media_address","server_media_port"})if(!values.count(k))return reject(ParseError::missing);
        const bool bootstrap=values.count("vk_call_link_file");
        for(auto k:{"turn_host","turn_port","turn_username","turn_password"}) {
            if(bootstrap && values.count(k))return reject(ParseError::invalid_value);
            if(!bootstrap && !values.count(k))return reject(ParseError::missing);
        }
        const bool pool = values.contains("credential_pool_dir");
        if ((!bootstrap && (values.contains("vk_setup_timeout_ms") || pool)) ||
            (values.contains("credential_pool_slot") && !pool))
            return reject(ParseError::invalid_value);
        if(bootstrap) {
            r.bootstrap.emplace();
            r.bootstrap->call_link_file = values["vk_call_link_file"];
            if (pool) {
                const auto& directory = values["credential_pool_dir"];
                if (!std::filesystem::path(directory).is_absolute() || directory.find('\r') != directory.npos)
                    return reject(ParseError::invalid_value);
                r.bootstrap->credential_pool_dir = directory;
                if (values.contains("credential_pool_slot")) {
                    const auto& text = values["credential_pool_slot"];
                    unsigned slot = 0;
                    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), slot);
                    if (error != std::errc{} || end != text.data() + text.size() || slot >= 15)
                        return reject(ParseError::invalid_value);
                    r.bootstrap->credential_pool_slot = slot;
                }
            }
            if(values.count("vk_setup_timeout_ms")) {
                unsigned long long n=0;
                if(!number(values["vk_setup_timeout_ms"],60000,n))return reject(ParseError::invalid_value);
                r.bootstrap->budget=std::chrono::milliseconds(n);
            }
        }
    } else for(auto& k:own)if(!(r.config.relay_first && k.starts_with("expected_relay_")) && !values.count(k))return reject(ParseError::missing);
    if(role==Role::server && r.config.relay_first && (values.contains("expected_relay_address") || values.contains("expected_relay_port")))return reject(ParseError::invalid_value);
    auto& c=r.config;c.cert_pem_path=values["cert_pem_path"];c.key_pem_path=values["key_pem_path"];
    const auto& fp=values["peer_fingerprint"];if(fp.size()!=64)return reject(ParseError::invalid_value);
    for(std::size_t i=0;i<32;++i){int a=hex(fp[i*2]),b=hex(fp[i*2+1]);if(a<0 || b<0)return reject(ParseError::invalid_value);c.peer_fingerprint[i]=static_cast<std::uint8_t>(a*16+b);}
    if(std::all_of(c.peer_fingerprint.begin(),c.peer_fingerprint.end(),[](auto b){return !b;}))return reject(ParseError::invalid_value);
    auto port=[&](const char* k,unsigned short& p){unsigned long long n=0;if(!number(values[k],65535,n))return false;p=static_cast<unsigned short>(n);return true;};
    if(!port("local_bind_port",c.local_bind_port) || !port("wg_peer_port",c.wg_peer_port) || c.local_bind_port==c.wg_peer_port)return reject(ParseError::invalid_value);
    if(role==Role::client) {
        asio::ip::address a;
        if(values.count("turn_bind_address") && !address(values["turn_bind_address"],c.turn_bind_address,c.external_network,true))return reject(ParseError::invalid_value);
        if(!address(values["server_media_address"],c.server_media_address,c.external_network) ||
           !port("server_media_port",c.server_media_port))return reject(ParseError::invalid_value);
        if(!r.bootstrap) {
            if(!address(values["turn_host"],a,c.external_network) || !port("turn_port",c.turn_port))return reject(ParseError::invalid_value);
            c.turn_host=a.to_string();c.turn_username=values["turn_username"];c.turn_password=values["turn_password"];
        }
        if(values.count("allocate_lifetime")){unsigned long long n=0;if(!number(values["allocate_lifetime"],std::numeric_limits<unsigned>::max(),n))return reject(ParseError::invalid_value);c.allocate_lifetime=static_cast<unsigned>(n);}
        if(c.server_media_port==c.local_bind_port || c.server_media_port==c.wg_peer_port ||
           (!r.bootstrap && (c.turn_port==c.local_bind_port || c.turn_port==c.wg_peer_port || c.turn_port==c.server_media_port)))return reject(ParseError::invalid_value);
    } else {
        if(!address(values["server_media_bind_address"],c.server_media_bind_address,c.external_network,true) || (!c.relay_first && !address(values["expected_relay_address"],c.expected_relay_address,c.external_network)) ||
           !port("server_media_bind_port",c.server_media_bind_port) || (!c.relay_first && !port("expected_relay_port",c.expected_relay_port)))return reject(ParseError::invalid_value);
        std::set<unsigned short> ports={c.local_bind_port,c.wg_peer_port,c.server_media_bind_port,c.expected_relay_port};
        if(ports.size()!=4)return reject(ParseError::invalid_value);
    }
    return r;
}
}
