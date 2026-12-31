// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/prctl.h>

#define SERVER_IP "10.73.0.1"
#define CLIENT_IP "10.73.0.2"
#define SERVER_PORT 16420
#define BASE_PORT 20000
#define PORTS 4

static struct tcp_info get_tcp_info(int fd) {
    struct tcp_info info;
    memset(&info, 0, sizeof(info));
    socklen_t len = sizeof(info);
    CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len));
    CHECK(len >= 104);
    return info;
}

static void run_server(int total) {
    int l = listen4(SERVER_IP, SERVER_PORT, 64, 1);
    set_timeos(l, 5000000);
    puts("READY");
    fflush(stdout);
    char buf[4], eof;
    for (int i = 0; i < total; ++i) {
        int fd = accept(l, NULL, NULL);
        CHECK(fd >= 0);
        set_timeos(fd, 5000000);
        read_exact(fd, buf, 4);
        CHECK(!memcmp(buf, "ping", 4));
        // Coalesce "pong" and FIN into one segment (packets_out == 1) so Linux's TLP uses the
        // 200 ms single-packet PTO instead of the 10 ms multi-packet PTO under heavy CPU load.
        for (size_t at = 0; at < 4;) {
            ssize_t n = send(fd, "pong" + at, 4 - at, MSG_NOSIGNAL | MSG_MORE);
            if (n < 0 && errno == EINTR) continue;
            CHECK(n > 0);
            at += (size_t)n;
        }
        CHECK(!shutdown(fd, SHUT_WR) && recv(fd, &eof, 1, 0) == 0);
        struct tcp_info info = get_tcp_info(fd);
        CHECK(info.tcpi_total_retrans == 0);
        CHECK(!close(fd));
    }
    CHECK(!close(l));
}

static void run_client(int count) {
    char buf[4], eof;
    unsigned refused_syns = 0;
    for (int i = 0; i < count; ++i) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0);
        set_opt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1);
        set_timeos(fd, 5000000);
        struct sockaddr_in local = addr4(CLIENT_IP, BASE_PORT + (i % PORTS));
        CHECK(!bind(fd, (struct sockaddr *)&local, sizeof(local)));
        struct sockaddr_in peer = addr4(SERVER_IP, SERVER_PORT);
        double start = now_sec();
        CHECK(!connect(fd, (struct sockaddr *)&peer, sizeof(peer)));
        double ms = (now_sec() - start) * 1000.0;
        if (ms > 200.0) {
            fprintf(stderr, "conn %d port %d connect latency %.1f ms > 200 ms\n",
                    i, BASE_PORT + (i % PORTS), ms);
            abort();
        }
        struct tcp_info connected = get_tcp_info(fd);
        send_all(fd, "ping", 4);
        read_exact(fd, buf, 4);
        CHECK(!memcmp(buf, "pong", 4));
        CHECK(recv(fd, &eof, 1, 0) == 0);
        struct tcp_info done = get_tcp_info(fd);
        // Process restarts reusing a server TIME-WAIT port may see Linux reject the first SYN
        // for an older timestamp; ntcp immediately answers with a bare RST + SYN copy (1
        // handshake retransmit, 0 backoff, <200ms). After the first reuse of each port in a
        // process, and across all data/FIN exchanges, zero retransmissions must occur.
        uint32_t max_syn_retrans = (i < PORTS) ? 1u : 0u;
        if (connected.tcpi_total_retrans > max_syn_retrans ||
            done.tcpi_total_retrans != connected.tcpi_total_retrans ||
            done.tcpi_backoff != 0) {
            fprintf(stderr, "conn %d port %d retrans=%u->%u backoff=%u connect=%.1fms\n",
                    i, BASE_PORT + (i % PORTS), connected.tcpi_total_retrans,
                    done.tcpi_total_retrans, done.tcpi_backoff, ms);
            abort();
        }
        refused_syns += connected.tcpi_total_retrans;
        CHECK(!close(fd));
    }
    printf("%u\n", refused_syns);
}

int main(int argc, char **argv) {
    CHECK(!prctl(PR_SET_PDEATHSIG, SIGTERM));
    CHECK(argc == 3);
    int n = atoi(argv[2]);
    CHECK(n > 0);
    if (!strcmp(argv[1], "--server")) run_server(n);
    else if (!strcmp(argv[1], "--client")) run_client(n);
    else CHECK(0);
    return 0;
}
