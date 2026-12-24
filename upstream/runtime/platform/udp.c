// UDP sockets for both systems (platform.h, "UDP"): Winsock and the BSD calls differ in a handful of names.
#include "platform.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Socket;
typedef int SockLen;
#define BAD_SOCKET INVALID_SOCKET
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int Socket;
typedef socklen_t SockLen;
#define BAD_SOCKET (-1)
#define closesocket close
#endif

struct PlatUdp {
    Socket s;
    uint16_t port;
};

static struct sockaddr_in to_sockaddr(uint64_t address) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl((uint32_t)(address >> 16));
    a.sin_port = htons((uint16_t)address);
    return a;
}

// What a socket is given before it is bound. 0 when it could not be made non-blocking, which the receive needs.
static int prepare(Socket s, size_t buffer) {
#ifdef _WIN32
    // Not for a child process: one started while a room is up would keep the port bound after the game closed it.
    SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    // Without this another program of the same user could bind the same port beside this socket.
    BOOL only = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&only, sizeof only);
    u_long on = 1;
    if (ioctlsocket(s, FIONBIO, &on)) return 0;
#else
    int flags = fcntl(s, F_GETFL);
    if (flags < 0 || fcntl(s, F_SETFL, flags | O_NONBLOCK)) return 0;
    fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
    if (buffer) {
        int bytes = buffer > 0x7fffffff ? 0x7fffffff : (int)buffer;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&bytes, sizeof bytes);
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&bytes, sizeof bytes);
    }
    return 1;
}

PlatUdp *plat_udp_open(uint32_t ip4, uint16_t port, size_t buffer) {
#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data)) return NULL;   // counted by Windows; plat_udp_close gives it back
#endif
    PlatUdp *u = calloc(1, sizeof *u);
    struct sockaddr_in a = to_sockaddr(plat_udp_address(ip4, port));
    SockLen n = sizeof a;
    if (u) u->s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (!u || u->s == BAD_SOCKET || !prepare(u->s, buffer) || bind(u->s, (struct sockaddr *)&a, sizeof a) ||
        getsockname(u->s, (struct sockaddr *)&a, &n)) {
        if (u && u->s != BAD_SOCKET) closesocket(u->s);
        free(u);
#ifdef _WIN32
        WSACleanup();
#endif
        return NULL;
    }
    u->port = ntohs(a.sin_port);
#ifdef _WIN32
    // Windows reports an earlier send to a port nobody listens on as an error of the next receive. A datagram that
    // found nobody is simply lost here.
    DWORD off = 0, got = 0;
    WSAIoctl(u->s, _WSAIOW(IOC_VENDOR, 12) /* SIO_UDP_CONNRESET */, &off, sizeof off, NULL, 0, &got, NULL, NULL);
#endif
    return u;
}

uint16_t plat_udp_port(const PlatUdp *u) { return u->port; }

uint32_t plat_udp_own_ip4(void) {
    PlatUdp *u = plat_udp_open(0, 0, 0);
    if (!u) return 0;
    // Connecting a UDP socket only picks the way and with it the socket's own address. The address is one kept for
    // documentation (RFC 5737): no computer has it.
    struct sockaddr_in a = to_sockaddr(plat_udp_address(0xc6336401u, 9));
    SockLen n = sizeof a;
    uint32_t ip4 = 0;
    if (!connect(u->s, (struct sockaddr *)&a, sizeof a) && !getsockname(u->s, (struct sockaddr *)&a, &n))
        ip4 = ntohl(a.sin_addr.s_addr);
    plat_udp_close(u);
    return ip4;
}

int plat_udp_send(PlatUdp *u, uint64_t to, const void *bytes, size_t n) {
    struct sockaddr_in a = to_sockaddr(to);
    return sendto(u->s, bytes, (int)n, 0, (struct sockaddr *)&a, sizeof a) == (int)n;
}

int plat_udp_recv(PlatUdp *u, uint64_t *from, void *buf, size_t cap, uint32_t ms) {
    struct sockaddr_in a;
    SockLen len = sizeof a;
#ifdef _WIN32
    fd_set set;
    FD_ZERO(&set);
    FD_SET(u->s, &set);
    struct timeval wait = {(long)(ms / 1000), (long)(ms % 1000 * 1000)};
    int ready = select(0, &set, NULL, NULL, &wait);
    if (ready <= 0) return ready < 0 ? -1 : 0;
    // The socket does not block: a datagram that was reported and is gone when it is read is "nothing came".
    int n = recvfrom(u->s, buf, (int)cap, 0, (struct sockaddr *)&a, &len);
    if (n < 0) {
        int e = WSAGetLastError();
        if (e == WSAEMSGSIZE) n = (int)cap + 1;
        else return e == WSAECONNRESET || e == WSAEWOULDBLOCK || e == WSAEINTR ? 0 : -1;
    }
#else
    struct pollfd p = {.fd = u->s, .events = POLLIN};
    int ready = poll(&p, 1, (int)ms);
    if (ready <= 0) return ready < 0 && errno != EINTR ? -1 : 0;
    // MSG_TRUNC: the datagram's real length, so that one too long is told from one that fits exactly
    ssize_t n = recvfrom(u->s, buf, cap, MSG_TRUNC, (struct sockaddr *)&a, &len);
    if (n < 0) return errno == EINTR || errno == EAGAIN || errno == ECONNREFUSED ? 0 : -1;
    if ((size_t)n > cap) n = (ssize_t)cap + 1;
#endif
    *from = plat_udp_address(ntohl(a.sin_addr.s_addr), ntohs(a.sin_port));
    return (int)n;
}

void plat_udp_close(PlatUdp *u) {
    if (!u) return;
    closesocket(u->s);
    free(u);
#ifdef _WIN32
    WSACleanup();
#endif
}
