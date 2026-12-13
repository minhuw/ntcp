// SPDX-License-Identifier: GPL-2.0-or-later
// Reuse the nine-byte echo peer; this client requests real TX completions.
#define main ack_only_main
#include "timestamping.c"
#undef main

int main(int argc, char **argv) {
    if (argc > 1) return ack_only_main(argc, argv);
    int fd = connect4("10.73.0.1", 16380, 0);
    set_opt_int(fd, SOL_SOCKET, 65, SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_TX_SCHED | SOF_TIMESTAMPING_TX_SOFTWARE |
                SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_TSONLY);
    int alias = dup(fd), ep = epoll_create1(0); CHECK(alias >= 0 && ep >= 0);
    struct epoll_event ev = {.events = 0, .data.fd = alias}; CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, alias, &ev));
    struct pollfd ready = {.fd = alias, .events = 0}; CHECK(poll(&ready, 1, 0) == 0);
    char data[] = "timestamp", received[9]; CHECK(write(fd, data, 4) == 4);
    send_ts_cmsg(alias, data + 4, 5, SOF_TIMESTAMPING_TX_SCHED | SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_TX_ACK);
    CHECK(!close(fd)); // Pending records survive original descriptor close.
    void *bad = mmap_none(4096); uint64_t stamps[2][3] = {{0}};
    for (int n = 0; n < 6; ++n) {
        CHECK(poll(&ready, 1, 3000) == 1 && (ready.revents & POLLERR));
        CHECK(epoll_wait(ep, &ev, 1, 3000) == 1 && ev.data.fd == alias && (ev.events & EPOLLERR));
        struct msghdr msg = {.msg_control = bad, .msg_controllen = 128};
        FAULT(recvmsg(alias, &msg, MSG_ERRQUEUE | MSG_DONTWAIT));
        CHECK(poll(&ready, 1, 0) == 1 && (ready.revents & POLLERR));
        unsigned char out[128] = {0}; msg.msg_control = out; msg.msg_controllen = sizeof(out);
        CHECK(recvmsg(alias, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) == 0 && msg.msg_flags == MSG_ERRQUEUE);
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        CHECK(c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == 65 && c->cmsg_len == CMSG_LEN(48));
        struct timespec ts[3]; memcpy(ts, CMSG_DATA(c), sizeof(ts));
        CHECK(ts[0].tv_sec > 0 && ts[0].tv_nsec >= 0 && ts[0].tv_nsec < 1000000000 && !ts[1].tv_sec && !ts[1].tv_nsec && !ts[2].tv_sec && !ts[2].tv_nsec);
        c = CMSG_NXTHDR(&msg, c);
        CHECK(c && c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR && c->cmsg_len >= CMSG_LEN(sizeof(struct sock_extended_err)));
        struct sock_extended_err ee; memcpy(&ee, CMSG_DATA(c), sizeof(ee));
        CHECK(ee.ee_errno == ENOMSG && ee.ee_origin == SO_EE_ORIGIN_TIMESTAMPING && !ee.ee_type && !ee.ee_code && !ee.ee_pad && ee.ee_info <= 2 && (ee.ee_data == 3 || ee.ee_data == 8));
        unsigned id = ee.ee_data == 3 ? 0 : 1; CHECK(!stamps[id][ee.ee_info] && !CMSG_NXTHDR(&msg, c));
        stamps[id][ee.ee_info] = (uint64_t)ts[0].tv_sec * 1000000000 + ts[0].tv_nsec;
        printf("TX id=%u phase=%u ns=%llu\n", ee.ee_data, ee.ee_info, (unsigned long long)stamps[id][ee.ee_info]); fflush(stdout);
    }
    for (int id = 0; id < 2; ++id)
        CHECK(stamps[id][SCM_TSTAMP_SCHED] > 0 && stamps[id][SCM_TSTAMP_SCHED] <= stamps[id][SCM_TSTAMP_SND] && stamps[id][SCM_TSTAMP_SND] <= stamps[id][SCM_TSTAMP_ACK]);
    struct msghdr empty = {0}; CHECK_ERRNO(recvmsg(alias, &empty, MSG_ERRQUEUE | MSG_DONTWAIT), EAGAIN);
    CHECK(poll(&ready, 1, 100) == 0 && epoll_wait(ep, &ev, 1, 0) == 0 && get_opt_int(alias, SOL_SOCKET, SO_ERROR) == 0);
    read_exact(alias, received, sizeof(received));
    CHECK(!memcmp(received, data, sizeof(received)) && !shutdown(alias, SHUT_WR) && read(alias, received, 1) == 0 && !munmap(bad, 4096) && !close(ep) && !close(alias));
    puts("PASS live TX SCHED/SND/ACK: two last-byte IDs, ordering, queue, poll/epoll, alias close, fault rollback");
}
