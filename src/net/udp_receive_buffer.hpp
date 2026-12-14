#pragma once

#include <sys/socket.h>
#include <initializer_list>

namespace wgtw::net {

// Leave enough kernel queue space for a burst while the event loop handles
// another socket. Some hosts reject large requests rather than clamping them.
inline int tune_udp_receive_buffer(int fd) noexcept {
    for (const int bytes : {1024 * 1024, 512 * 1024, 256 * 1024}) {
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes)) == 0)
            break;
    }
    int effective = 0;
    socklen_t length = sizeof(effective);
    if (::getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &effective, &length) != 0)
        return 0;
    return effective;
}

}
