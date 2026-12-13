// SPDX-License-Identifier: GPL-2.0-or-later
#include "common.h"
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>

static void send_ts_cmsg(int fd, void *buf, size_t len, uint32_t generation) {
    unsigned char ctrl[CMSG_SPACE(sizeof(uint32_t))] = {0}; struct iovec iov = {buf, len};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctrl, .msg_controllen = sizeof(ctrl)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = 65; c->cmsg_len = CMSG_LEN(4);
    memcpy(CMSG_DATA(c), &generation, 4); CHECK(sendmsg(fd, &m, 0) == (ssize_t)len);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--invalid")) { CHECK_ERRNO(socket(AF_INET, SOCK_STREAM, 0), EINVAL); return 0; }
    if (argc > 1) {
        int l = listen4(NULL, 16380, 1, 0); puts("READY"); fflush(stdout);
        int peer = accept(l, NULL, NULL); CHECK(peer >= 0); char bytes[9];
        read_exact(peer, bytes, 9);
        CHECK(write(peer, bytes, 9) == 9 && !shutdown(peer, SHUT_WR) && read(peer, bytes, 1) == 0 && !close(peer) && !close(l));
        return 0;
    }
    int fd = connect4("10.73.0.1", 16380, 0);
    int flags = SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_TX_SCHED |
                SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_TSONLY;
    set_opt_int(fd, SOL_SOCKET, 65, flags);
    int alias = dup(fd), value[2] = {-1, -1}, invalid = 1 << 30; socklen_t len = sizeof(value);
    CHECK(alias >= 0 && !getsockopt(alias, SOL_SOCKET, 65, value, &len) && len == 8 && value[0] == flags && !value[1]);
    CHECK_ERRNO(setsockopt(fd, SOL_SOCKET, 37, &invalid, 4), EINVAL);
    char data[] = "timestamp", received[9]; send_ts_cmsg(alias, data, 9, SOF_TIMESTAMPING_TX_ACK);
    struct pollfd pfd = {fd, POLLERR, 0}; CHECK(poll(&pfd, 1, 3000) == 1 && (pfd.revents & POLLERR));
    void *bad = mmap_none(4096); unsigned char out[128] = {0}, stamp[48];
    struct msghdr msg = {.msg_control = bad, .msg_controllen = 128};
    FAULT(recvmsg(fd, &msg, MSG_ERRQUEUE));
    msg.msg_control = out; msg.msg_controllen = sizeof(out);
    CHECK(recvmsg(alias, &msg, MSG_ERRQUEUE) == 0 && msg.msg_flags == MSG_ERRQUEUE);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg); CHECK(c && c->cmsg_type == 65 && c->cmsg_len == CMSG_LEN(48));
    struct timespec *ts = (void *)CMSG_DATA(c); CHECK(ts[0].tv_sec > 0 && !ts[1].tv_sec && !ts[2].tv_sec);
    c = CMSG_NXTHDR(&msg, c); CHECK(c && c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR);
    struct sock_extended_err *ee = (void *)CMSG_DATA(c);
    CHECK(ee->ee_errno == ENOMSG && ee->ee_origin == SO_EE_ORIGIN_TIMESTAMPING && ee->ee_info == 2 && ee->ee_data == 8);
    CHECK_ERRNO(recvmsg(fd, &msg, MSG_ERRQUEUE), EAGAIN);
    struct iovec iov = {received, 9};
    msg = (struct msghdr){.msg_iov = &iov, .msg_iovlen = 1, .msg_control = bad, .msg_controllen = 128};
    FAULT(recvmsg(fd, &msg, 0));
    msg.msg_control = out; msg.msg_controllen = sizeof(out);
    CHECK(recvmsg(alias, &msg, MSG_PEEK) == 9 && !memcmp(received, data, 9));
    c = CMSG_FIRSTHDR(&msg); CHECK(c && c->cmsg_type == 65); memcpy(stamp, CMSG_DATA(c), 48);
    msg.msg_controllen = sizeof(out);
    CHECK(recvmsg(fd, &msg, 0) == 9 && !memcmp(received, data, 9));
    c = CMSG_FIRSTHDR(&msg); CHECK(c && !memcmp(stamp, CMSG_DATA(c), 48));
    CHECK(!munmap(bad, 4096) && !shutdown(fd, SHUT_WR) && read(fd, received, 1) == 0 && !close(alias) && !close(fd));
    puts("PASS live timestamp ABI, per-send override, alias, RX PEEK/fault rollback"); return 0;
}
