#include "../net/udp_receive_buffer.hpp"
#include "local_datagram_port.hpp"
#include <algorithm>

namespace wgtw::udp {
LocalDatagramPort::LocalDatagramPort(asio::io_context& io,Config cfg):config_(std::move(cfg)),socket_(io) {}
LocalDatagramPort::~LocalDatagramPort() {close();}
bool LocalDatagramPort::start() {
    const auto loop=asio::ip::make_address("127.0.0.1");
    if(closed_ || socket_.is_open() || config_.listen_endpoint.address()!=loop || config_.peer_endpoint.address()!=loop ||
       !config_.listen_endpoint.port() || !config_.peer_endpoint.port() || config_.listen_endpoint==config_.peer_endpoint ||
       !config_.payload_cap || config_.payload_cap>1178) return false;
    asio::error_code ec;socket_.open(asio::ip::udp::v4(),ec);if(ec)return false;
    socket_.bind(config_.listen_endpoint,ec);
    if(ec){socket_.close(ec);return false;}
    local_=socket_.local_endpoint(ec);if(ec){socket_.close(ec);return false;}
    net::tune_udp_receive_buffer(socket_.native_handle());
    receive_next();return true;
}
void LocalDatagramPort::close() noexcept {
    if(closed_)return;closed_=true;queued_=active_ ? 1 : 0;
    asio::error_code ec;socket_.cancel(ec);socket_.close(ec);
}
void LocalDatagramPort::fail(asio::error_code ec) {close();if(failure_)failure_(ec);}
LocalDatagramPort::SendResult LocalDatagramPort::submit(std::span<const std::byte> p) {
    if(closed_ || !socket_.is_open())return SendResult::closed;
    if(p.empty() || p.size()>config_.payload_cap){++counters_.oversize_drops;return SendResult::over_cap;}
    if(!can_submit()){++counters_.send_busy_drops;return SendResult::busy;}
    auto& packet=packets_[(head_+queued_)%packets_.size()];
    std::copy(p.begin(),p.end(),packet.bytes.begin());packet.size=p.size();++queued_;
    pump();
    return SendResult::ok;
}
void LocalDatagramPort::pump() {
    if (!closed_ && !active_ && queued_) {
        active_ = true;
        launch_send();
    }
}
void LocalDatagramPort::launch_send() {
    ++operations_;++counters_.sent;
    const auto& packet=packets_[head_];
    socket_.async_send_to(asio::buffer(packet.bytes.data(),packet.size),config_.peer_endpoint,[this](asio::error_code ec,std::size_t n){
        --operations_;const bool complete=!ec && n==packets_[head_].size;
        head_=(head_+1)%packets_.size();--queued_;active_=false;
        if(complete){++counters_.send_completions;++counters_.delivered;}
        if(closed_)return;
        if(!complete){++counters_.send_failures;fail(ec?ec:asio::error::fault);return;}
        if(wakeup_)wakeup_();
    });
}
void LocalDatagramPort::receive_next() {
    if(closed_)return;++operations_;
    socket_.async_receive_from(asio::buffer(receive_buffer_.data(),config_.payload_cap+1),sender_,
        [this](asio::error_code ec,std::size_t n){
            --operations_;if(closed_)return;
            if(ec && ec!=asio::error::message_size){fail(ec);return;}
            if(sender_!=config_.peer_endpoint)++counters_.unknown_source_drops;
            else if(ec || n>config_.payload_cap)++counters_.oversize_drops;
            else if(!n)++counters_.empty_drops;
            else{++counters_.received;if(receive_)receive_(std::span(receive_buffer_.data(),n));}
            if(!closed_)receive_next();
        });
}
}
