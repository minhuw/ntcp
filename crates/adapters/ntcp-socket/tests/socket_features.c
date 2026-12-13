// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <limits.h>
#include <linux/tcp.h>
#include <stddef.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>

#ifndef TCP_INQ
#define TCP_INQ 36
#endif
_Static_assert(offsetof(struct tcp_info, tcpi_last_data_recv) == 52, "last_data_recv ABI");
_Static_assert(offsetof(struct tcp_info, tcpi_notsent_bytes) == 144, "notsent ABI");
_Static_assert(offsetof(struct tcp_info, tcpi_busy_time) == 168, "busy ABI");
_Static_assert(offsetof(struct tcp_info, tcpi_rwnd_limited) == 176, "rwnd ABI");
_Static_assert(offsetof(struct tcp_info, tcpi_sndbuf_limited) == 184, "sndbuf ABI");

static void set_tcp(int fd, int opt, int val) { set_opt_int(fd, IPPROTO_TCP, opt, val); }
static int get_tcp(int fd, int opt) { return get_opt_int(fd, IPPROTO_TCP, opt); }
static void queue(int fd, int expected) {
    int bytes = 0;
    for (int i = 0; i < 5000; i++) { CHECK(!ioctl(fd, FIONREAD, &bytes)); if (bytes == expected) return; usleep(1000); }
    fprintf(stderr, "queue: expected %d, got %d\n", expected, bytes); abort();
}
static void edge(int ep, uint32_t expected) {
    struct epoll_event ev = {0};
    CHECK(epoll_wait(ep, &ev, 1, 1000) == 1 && ev.events == expected && ev.data.u64 == 42 && epoll_wait(ep, &ev, 1, 0) == 0);
}
static int inq(int fd, int flags, size_t count, size_t cap) {
    char data[32] = {0}; struct iovec v[2] = {{data, count / 2}, {data + count / 2, count - count / 2}};
    _Alignas(struct cmsghdr) unsigned char ctrl[32]; memset(ctrl, 0xaa, sizeof(ctrl));
    struct msghdr msg = {.msg_iov = v, .msg_iovlen = 2, .msg_control = ctrl, .msg_controllen = cap};
    ssize_t rec = recvmsg(fd, &msg, flags);
    if (rec != (ssize_t)count) fprintf(stderr, "recvmsg: flags=%d count=%zu capacity=%zu returned=%zd errno=%d\n", flags, count, cap, rec, errno);
    CHECK(rec == (ssize_t)count);
    if (cap < sizeof(struct cmsghdr)) { CHECK(msg.msg_controllen == 0 && (msg.msg_flags & MSG_CTRUNC)); return -1; }
    size_t len = cap < CMSG_LEN(4) ? cap : CMSG_LEN(4), used = cap < CMSG_SPACE(4) ? cap : CMSG_SPACE(4);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    CHECK(msg.msg_controllen == used && !!(msg.msg_flags & MSG_CTRUNC) == (cap < CMSG_LEN(4)) &&
          cm && cm->cmsg_len == len && cm->cmsg_level == IPPROTO_TCP && cm->cmsg_type == TCP_INQ && ctrl[len] == 0xaa);
    if (len < CMSG_LEN(4)) return -1;
    int res; memcpy(&res, CMSG_DATA(cm), 4); return res;
}
static void hold_and_flush(int fd, const char *ch, int flags, int opt, int val) {
    struct pollfd p = {fd, POLLIN, 0};
    CHECK(send(fd, ch, 1, flags | MSG_NOSIGNAL) == 1 && poll(&p, 1, 20) == 0);
    set_tcp(fd, opt, val); queue(fd, 1); CHECK(inq(fd, 0, 1, 24) == 0);
}

int main(int argc, char **argv) {
    CHECK(argc == 4); alarm(20);
    int managed = strstr(argv[3], "managed") != NULL, fd = connect4(argv[1], atoi(argv[2]), 0);
    if (strstr(argv[3], "admission")) {
        set_tcp(fd, TCP_CORK, 1); set_tcp(fd, TCP_NOTSENT_LOWAT, 4000); char payload[8000] = {0};
        ssize_t first = send(fd, payload, sizeof(payload), MSG_DONTWAIT | MSG_MORE);
        ssize_t next = send(fd, payload, 1, MSG_DONTWAIT | MSG_MORE);
        struct tcp_info info = {0}; socklen_t sz = sizeof(info); CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &sz));
        fprintf(stderr, "admission: first=%zd next=%zd notsent=%u mss=%u\n", first, next, info.tcpi_notsent_bytes, info.tcpi_snd_mss);
        CHECK(first == 8000 && next == 1 && info.tcpi_snd_mss > 0 &&
              info.tcpi_notsent_bytes >= 8001 % info.tcpi_snd_mss &&
              info.tcpi_notsent_bytes <= 8001 &&
              (8001 - info.tcpi_notsent_bytes) % info.tcpi_snd_mss == 0);
        if (!managed) CHECK(info.tcpi_notsent_bytes == 8001);
        close(fd); puts("PASS: LOWAT skb/batch_goal admission"); return 0;
    }
    if (strstr(argv[3], "lowwater")) {
        set_opt_int(fd, SOL_SOCKET, SO_SNDBUF, 65536); set_tcp(fd, TCP_NOTSENT_LOWAT, 4000);
        char payload[4096] = {0}; size_t sent = 0; struct pollfd p = {fd, POLLOUT, 0};
        for (int i = 0; i < 10000; i++) {
            ssize_t n = send(fd, payload, sizeof(payload), MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE | MSG_EOR);
            if (n == -1) { CHECK(errno == EAGAIN); if (poll(&p, 1, 20) == 0) break; }
            else { CHECK(n > 0); sent += (size_t)n; }
            CHECK(i != 9999);
        }
        unsigned char info[280] = {0}; socklen_t sz = sizeof(info); uint32_t notsent;
        CHECK(sent > 0 && !getsockopt(fd, IPPROTO_TCP, TCP_INFO, info, &sz) && sz >= 148);
        memcpy(&notsent, info + 144, 4); CHECK(notsent >= 2000 && poll(&p, 1, 0) == 0);
        CHECK_ERRNO(send(fd, payload, 1, MSG_DONTWAIT | MSG_NOSIGNAL), EAGAIN);
        set_tcp(fd, TCP_NOTSENT_LOWAT, -1); int writable = poll(&p, 1, 1000);
        if (writable != 1) fprintf(stderr, "lowwater: sent=%zu notsent=%u poll=%d revents=%d\n", sent, notsent, writable, p.revents);
        CHECK(writable == 1 && (p.revents & POLLOUT));
        close(fd); puts("PASS: notsent-only write backpressure and option-change writable wake"); return 0;
    }

    CHECK(get_tcp(fd, TCP_NOTSENT_LOWAT) == 0);
    for (int i = 0; i < 4; i++) { int v = (int[]){0, 4000, -1, INT_MIN}[i]; set_tcp(fd, TCP_NOTSENT_LOWAT, v); CHECK(get_tcp(fd, TCP_NOTSENT_LOWAT) == v); }
    int value = 3; CHECK_ERRNO(setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &value, 3), EINVAL);
    set_tcp(fd, TCP_NOTSENT_LOWAT, 0);
    for (int bad = -1; bad <= 2; bad += 3) CHECK_ERRNO(setsockopt(fd, IPPROTO_TCP, TCP_INQ, &bad, 4), EINVAL);
    set_tcp(fd, TCP_INQ, 1); CHECK(get_tcp(fd, TCP_INQ) == 1);
    for (socklen_t len = 0; len <= 280; len++) {
        unsigned char info[281]; memset(info, 0xa5, sizeof(info)); socklen_t used = len;
        CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, info, &used) && used <= len && info[used] == 0xa5);
    }
    unsigned char info[280]; socklen_t neg = UINT_MAX; CHECK_ERRNO(getsockopt(fd, IPPROTO_TCP, TCP_INFO, info, &neg), EINVAL);

    int ep = epoll_create1(EPOLL_CLOEXEC), ep2 = epoll_create1(EPOLL_CLOEXEC); CHECK(ep >= 0 && ep2 >= 0);
    epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN | EPOLLOUT | EPOLLET, 42);
    epoll_ctl_u64(ep2, EPOLL_CTL_ADD, fd, EPOLLIN | EPOLLOUT | EPOLLET, 42);
    edge(ep, EPOLLOUT); edge(ep2, EPOLLOUT);
    for (int i = 0; i < 4; i++) { set_tcp(fd, TCP_NOTSENT_LOWAT, (int[]){4000, 4000, -1, 0}[i]); edge(ep, EPOLLOUT); edge(ep2, EPOLLOUT); }
    close(ep2);

    CHECK(send(fd, "A", 1, MSG_NOSIGNAL) == 1); queue(fd, 6);
    void *bad = mmap_none(4096); FAULT(epoll_wait(ep, bad, 1, 0)); edge(ep, EPOLLIN | EPOLLOUT);
    for (size_t cap = 0; cap <= 25; cap++) { int h = inq(fd, MSG_PEEK, 3, cap); if (cap >= CMSG_LEN(4)) CHECK(h == 6); }
    struct epoll_event ev, mixed[2];
    CHECK(inq(fd, 0, 2, 24) == 4 && epoll_wait(ep, &ev, 1, 0) == 0);
    int alias = dup(fd); CHECK(alias >= 0 && send(alias, "B", 1, MSG_NOSIGNAL) == 1);
    queue(fd, 7); edge(ep, EPOLLIN | EPOLLOUT);
    epoll_ctl_u64(ep, EPOLL_CTL_MOD, fd, EPOLLIN | EPOLLOUT | EPOLLET | EPOLLONESHOT, 42);
    int native = eventfd(1, EFD_CLOEXEC); CHECK(native >= 0);
    epoll_ctl_u64(ep, EPOLL_CTL_ADD, native, EPOLLIN | EPOLLONESHOT, 84);
    FAULT(epoll_wait(ep, bad, 2, 0));
    CHECK(epoll_wait(ep, mixed, 2, 0) == 2 && mixed[0].data.u64 + mixed[1].data.u64 == 126);
    for (int i = 0; i < 2; i++) CHECK(mixed[i].events == (mixed[i].data.u64 == 42 ? EPOLLIN | EPOLLOUT : EPOLLIN));
    CHECK(epoll_wait(ep, &ev, 1, 0) == 0); close(native);
    epoll_ctl_u64(ep, EPOLL_CTL_MOD, fd, EPOLLIN | EPOLLOUT | EPOLLET | EPOLLONESHOT, 42); edge(ep, EPOLLIN | EPOLLOUT);
    int alias_ep = epoll_create1(EPOLL_CLOEXEC); CHECK(alias_ep >= 0);
    epoll_ctl_u64(alias_ep, EPOLL_CTL_ADD, alias, EPOLLIN | EPOLLET, 42); edge(alias_ep, EPOLLIN);
    if (managed) {
        char d[2]; struct iovec v = {d, 2}; struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = bad, .msg_controllen = 24};
        FAULT(recvmsg(fd, &m, 0)); queue(fd, 7);
    }
    CHECK(inq(fd, 0, 7, 24) == 0);

    set_tcp(fd, TCP_CORK, 1); CHECK(get_tcp(fd, TCP_CORK) == 1); hold_and_flush(fd, "C", 0, TCP_NODELAY, 1); CHECK(get_tcp(fd, TCP_CORK) == 1);
    set_tcp(fd, TCP_CORK, 0); hold_and_flush(fd, "D", MSG_MORE, TCP_NODELAY, 1);
    set_tcp(fd, TCP_CORK, 1); hold_and_flush(fd, "E", 0, TCP_CORK, 0);
    struct pollfd p = {fd, POLLIN, 0}, fin = {fd, POLLRDHUP, 0};
    CHECK(send(fd, "F", 1, MSG_EOR | MSG_NOSIGNAL) == 1); queue(fd, 3);
    CHECK(poll(&p, 1, 1000) == 1 && poll(&fin, 1, 1000) == 1 && (fin.revents & POLLRDHUP));
    CHECK(inq(fd, MSG_PEEK, 3, 24) == 4 && inq(fd, 0, 3, 24) == 1 && inq(fd, 0, 0, 24) == 1);
    close(fd); edge(alias_ep, EPOLLIN);
    ev = (struct epoll_event){.events = EPOLLIN | EPOLLOUT | EPOLLET | EPOLLONESHOT, .data.u64 = 42};
    CHECK_ERRNO(epoll_ctl(ep, EPOLL_CTL_MOD, alias, &ev), ENOENT);
    close(alias); CHECK(epoll_wait(alias_ep, &ev, 1, 0) == 0);
    close(alias_ep); close(ep); munmap(bad, 4096);
    puts("PASS: ET, INQ CMSG ABI, uint lowwater, CORK/NODELAY/MORE/EOR, short TCP_INFO");
}
