#pragma once

#include <asio/ip/udp.hpp>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <span>
#include <sys/socket.h>
#include <netinet/in.h>

#if defined(__linux__) && defined(WGTW_MUX_BATCH_IO)
#define WGTW_MUX_USE_MMSG 1
#endif

// Bounded, nonblocking IPv4 datagrams. Linux amortizes system calls; other
// platforms retain one message per call. No packet waits for a full batch.
class MuxSocketIo {
public:
    static constexpr std::size_t batch_size = 32, packet_cap = 1178;
#ifdef WGTW_MUX_USE_MMSG
    static constexpr std::size_t receive_batch_size = batch_size;
#else
    static constexpr std::size_t receive_batch_size = 1;
#endif
    struct Received {
        std::array<char, packet_cap+1> data;
        asio::ip::udp::endpoint sender;
        std::size_t size = 0;
        bool truncated = false;
    };
    struct Outgoing {
        const char* data;
        std::size_t size;
        const asio::ip::udp::endpoint* destination;
    };
    explicit MuxSocketIo(int fd) : fd_(fd) {
        socklen_t size=sizeof(receive_buffer_bytes);
        if (::getsockopt(fd_,SOL_SOCKET,SO_RCVBUF,&receive_buffer_bytes,&size)!=0)
            receive_buffer_bytes=0;
#ifdef __linux__
        const int enabled=1;
        overflow_available=::setsockopt(fd_,SOL_SOCKET,SO_RXQ_OVFL,&enabled,sizeof(enabled))==0;
#endif
    }

    // Returns zero for an empty/interrupted nonblocking read, -1 for an error.
    int receive(std::size_t limit) {
        limit=std::min(limit,receive_batch_size);
        if (!limit) return 0;
        for(std::size_t i=0;i<limit;++i) {
            auto& h=receive_header(i); h={};
            vectors_[i]={received[i].data.data(),received[i].data.size()};
            h.msg_iov=&vectors_[i]; h.msg_iovlen=1;
            h.msg_name=&sources_[i]; h.msg_namelen=sizeof(sources_[i]);
#ifdef __linux__
            h.msg_control=controls_[i].data.data(); h.msg_controllen=controls_[i].data.size();
#endif
        }
        ++receive_calls;
#ifdef WGTW_MUX_USE_MMSG
        const int count=::recvmmsg(fd_,receives_.data(),static_cast<unsigned>(limit),MSG_DONTWAIT,nullptr);
#else
        const auto size=::recvmsg(fd_,&receives_[0],MSG_DONTWAIT);
        const int count=size<0 ? -1 : 1;
        if(size>=0) received[0].size=static_cast<std::size_t>(size);
#endif
        if(count<0) {
            if(errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR) {
                ++receive_batch_hist[0];
                return 0;
            }
            return -1;
        }
        ++receive_batch_hist[static_cast<std::size_t>(count)];
        for(int n=0;n<count;++n) {
            const auto i=static_cast<std::size_t>(n); auto& item=received[i]; auto& h=receive_header(i);
#ifdef WGTW_MUX_USE_MMSG
            item.size=receives_[i].msg_len;
#endif
#ifdef __linux__
            for(auto* c=CMSG_FIRSTHDR(&h);c;c=CMSG_NXTHDR(&h,c)) {
                if(c->cmsg_level==SOL_SOCKET && c->cmsg_type==SO_RXQ_OVFL && c->cmsg_len==CMSG_LEN(sizeof(std::uint32_t))) {
                    std::uint32_t dropped; std::memcpy(&dropped,CMSG_DATA(c),sizeof(dropped));
                    kernel_drops+=static_cast<std::uint32_t>(dropped-last_overflow_); last_overflow_=dropped;
                }
            }
#endif
            item.truncated=(h.msg_flags&MSG_TRUNC)!=0 || item.size>packet_cap;
            item.sender={};
            if(h.msg_namelen==sizeof(sockaddr_in) && sources_[i].sin_family==AF_INET)
                item.sender={asio::ip::address_v4(ntohl(sources_[i].sin_addr.s_addr)),ntohs(sources_[i].sin_port)};
        }
        return count;
    }

    enum class SendStatus { accepted, blocked, failed };
    struct SendAttempt { int count; int error=0; std::size_t requested=0; };
    using SendStatuses = std::array<SendStatus,batch_size>;
    struct SendAllowed { bool operator()(std::size_t) const { return true; } };

    // The callback receives the unsent suffix only. This factored state machine
    // also permits deterministic partial/EAGAIN fixtures on non-Linux hosts.
    // Every syscall advances at least one message or returns: at most 32 calls.
    template<class SendCall,class Before=SendAllowed>
    SendStatuses send_detailed_using(std::size_t count, SendCall&& call,Before before={}) {
        SendStatuses result;
        result.fill(SendStatus::blocked);
        if(count>batch_size) { result.fill(SendStatus::failed); return result; }
        std::size_t offset=0;
        while(offset<count) {
            // Recheck owner deadlines/work budget before every actual syscall,
            // including retries after a partial prefix. A withheld suffix stays
            // owned by the caller and is not a socket-backpressure observation.
            if(!before(offset)) break;
            ++send_calls;
            const auto attempt=call(offset,count-offset);
            if(attempt.count<=0) {
                if(attempt.count==0 || attempt.error==EAGAIN || attempt.error==EWOULDBLOCK ||
                   attempt.error==ENOBUFS || attempt.error==EINTR) {
                    if(attempt.count<0 && attempt.error==EINTR) ++send_interrupted;
                    else ++send_blocked;
                    break;
                }
                ++send_hard_errors;
                result[offset++]=SendStatus::failed;
                continue;
            }
            // Native calls cannot exceed the supplied suffix. Refuse a broken
            // test/backend contract rather than indexing beyond fixed storage.
            if(static_cast<std::size_t>(attempt.count)>count-offset) {
                ++send_hard_errors;
                break;
            }
            const auto requested=attempt.requested ? attempt.requested : count-offset;
            if(static_cast<std::size_t>(attempt.count)<requested) ++send_partial;
            for(int n=0;n<attempt.count;++n) result[offset++]=SendStatus::accepted;
        }
        return result;
    }

    // A partial Linux send advances only over accepted messages. An individual
    // hard error consumes that datagram; backpressure retains the whole suffix.
    template<class Before=SendAllowed>
    SendStatuses send_detailed(std::span<const Outgoing> packets,Before before={}) {
        if(packets.size()>batch_size) {
            SendStatuses failed; failed.fill(SendStatus::failed); return failed;
        }
        for(std::size_t i=0;i<packets.size();++i) {
            auto& h=send_header(i); h={};
            send_vectors_[i]={const_cast<char*>(packets[i].data),packets[i].size};
            h.msg_iov=&send_vectors_[i]; h.msg_iovlen=1;
            h.msg_name=const_cast<asio::ip::udp::endpoint::data_type*>(packets[i].destination->data());
            h.msg_namelen=static_cast<socklen_t>(packets[i].destination->size());
        }
        std::array<std::size_t,batch_size> lengths{};
        auto result=send_detailed_using(packets.size(),[&](std::size_t offset,std::size_t remaining) {
#ifdef WGTW_MUX_USE_MMSG
            const int count=::sendmmsg(fd_,sends_.data()+offset,static_cast<unsigned>(remaining),MSG_DONTWAIT);
            if(count>0) for(int n=0;n<count;++n) {
                const auto i=offset+static_cast<std::size_t>(n);
                lengths[i]=sends_[i].msg_len;
            }
#else
            (void)remaining;
            const auto size=::sendmsg(fd_,&sends_[offset],MSG_DONTWAIT);
            const int count=size<0 ? -1 : 1;
            if(size>=0) lengths[offset]=static_cast<std::size_t>(size);
#endif
#ifdef WGTW_MUX_USE_MMSG
            return SendAttempt{count,count<0 ? errno : 0};
#else
            return SendAttempt{count,count<0 ? errno : 0,1};
#endif
        },before);
        for(std::size_t i=0;i<packets.size();++i) {
            if(result[i]==SendStatus::accepted && lengths[i]!=packets[i].size) {
                result[i]=SendStatus::failed;
                ++send_hard_errors;
            }
        }
        return result;
    }

    // Compatibility for immediate outputs, which discard any unaccepted item.
    std::array<bool,batch_size> send(std::span<const Outgoing> packets) {
        const auto result=send_detailed(packets);
        std::array<bool,batch_size> accepted{};
        for(std::size_t i=0;i<std::min(packets.size(),batch_size);++i)
            accepted[i]=result[i]==SendStatus::accepted;
        return accepted;
    }

    std::array<Received,batch_size> received;
    int receive_buffer_bytes=0;
    bool overflow_available=false;
    std::uint64_t kernel_drops=0,receive_calls=0,send_calls=0;
    std::uint64_t send_blocked=0,send_partial=0,send_hard_errors=0,send_interrupted=0;
    std::array<std::uint64_t,batch_size+1> receive_batch_hist{};
private:
    msghdr& receive_header(std::size_t i) {
#ifdef WGTW_MUX_USE_MMSG
        return receives_[i].msg_hdr;
#else
        return receives_[i];
#endif
    }
    msghdr& send_header(std::size_t i) {
#ifdef WGTW_MUX_USE_MMSG
        return sends_[i].msg_hdr;
#else
        return sends_[i];
#endif
    }
    int fd_;
    std::array<iovec,batch_size> vectors_{},send_vectors_{};
    std::array<sockaddr_in,batch_size> sources_{};
#ifdef WGTW_MUX_USE_MMSG
    std::array<mmsghdr,batch_size> receives_{},sends_{};
#else
    std::array<msghdr,batch_size> receives_{},sends_{};
#endif
#ifdef __linux__
    struct Control { alignas(cmsghdr) std::array<char,CMSG_SPACE(sizeof(std::uint32_t))> data; };
    std::array<Control,batch_size> controls_;
    std::uint32_t last_overflow_=0;
#endif
};
