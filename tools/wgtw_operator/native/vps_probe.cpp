#include "vps_platform.hpp"

#include <asio.hpp>
#include <array>
#include <csignal>
#include <stdexcept>

namespace wgtw::vps {
namespace {
using asio::ip::tcp;
using namespace std::chrono_literals;
constexpr unsigned short probe_port = 7081;
constexpr std::string_view header =
    "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n"
    "Content-Type: application/octet-stream\r\n\r\n";
constexpr auto response = [] {
    std::array<char, header.size()+65536> bytes {};
    for (std::size_t i=0;i<header.size();++i)
        bytes[i]=header[i];
    for (std::size_t i=0;i<65536;++i)
        bytes[header.size()+i]=static_cast<char>((i*17+11)&255);
    return bytes;
}();

bool allowed_request(std::string_view request)
{
    const auto line_end = request.find("\r\n");
    const auto first = request.substr(0,line_end);
    if (first != "GET /blob HTTP/1.1" && first != "GET /blob HTTP/1.0")
        return false;
    std::size_t lines = 0;
    for (std::size_t i = 0; (i=request.find("\r\n",i)) != request.npos; i+=2) {
        if (++lines > 21)
            return false;
    }
    return true;
}

class Server {
public:
    Server(asio::io_context& io, const asio::ip::address_v4& address)
        : socket_(io), acceptor_(io), deadline_(io), signals_(io,SIGINT,SIGTERM)
    {
        const tcp::endpoint endpoint(address,probe_port);
        acceptor_.open(endpoint.protocol());
        acceptor_.set_option(tcp::acceptor::reuse_address(true));
        acceptor_.bind(endpoint);
        acceptor_.listen(8);
        signals_.async_wait([this](const asio::error_code& error,int) {
            if (error)
                return;
            asio::error_code ignored;
            acceptor_.close(ignored);
            socket_.close(ignored);
            deadline_.cancel();
        });
        accept();
    }

private:
    void accept()
    {
        if (!acceptor_.is_open())
            return;
        acceptor_.async_accept(socket_,[this](const asio::error_code& error) {
            if (error == asio::error::operation_aborted)
                return;
            if (error)
                throw asio::system_error(error);
            timed_out_ = false;
            deadline_.expires_after(10s);
            deadline_.async_wait([this](const asio::error_code& error) {
                if (!error) {
                    timed_out_ = true;
                    asio::error_code ignored;
                    socket_.close(ignored);
                }
            });
            request_.clear();
            asio::async_read_until(socket_,asio::dynamic_buffer(request_,8192),"\r\n\r\n",
                [this](const asio::error_code& error,std::size_t bytes) {
                    if (error || timed_out_ || !allowed_request(std::string_view(request_).substr(0,bytes))) {
                        finish();
                        return;
                    }
                    asio::async_write(socket_,asio::buffer(response),
                        [this](const asio::error_code&,std::size_t) { finish(); });
                });
        });
    }

    void finish()
    {
        deadline_.cancel();
        asio::error_code ignored;
        socket_.close(ignored);
        accept();
    }

    tcp::socket socket_;
    tcp::acceptor acceptor_;
    asio::steady_timer deadline_;
    asio::signal_set signals_;
    std::string request_;
    bool timed_out_ = false;
};

} // namespace

void probe(const std::string& address)
{
    asio::error_code error;
    const auto value = asio::ip::make_address_v4(address,error);
    const auto n = value.to_uint();
    if (error || (!value.is_loopback() && (n & 0xff000000u) != 0x0a000000u &&
                   (n & 0xfff00000u) != 0xac100000u && (n & 0xffff0000u) != 0xc0a80000u))
        throw std::invalid_argument("private_probe_address_required");
    asio::io_context io;
    const Server server(io,value);
    io.run();
}

} // namespace wgtw::vps
