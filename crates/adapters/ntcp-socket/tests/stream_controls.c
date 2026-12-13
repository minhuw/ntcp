// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <pthread.h>

static void elapsed(double start) { double s = now_sec() - start; CHECK(s >= .07 && s < 2.0); }
static int connected(const char *ip, int port) { int fd = connect4(ip, port, 0); set_timeos(fd, 150000); return fd; }
static struct timeval check_timeo_150ms(int fd, int opt) {
    struct timeval t = {0}; socklen_t n = sizeof(t);
    CHECK(!getsockopt(fd, SOL_SOCKET, opt, &t, &n) && n == sizeof(t) && t.tv_sec == 0 && t.tv_usec >= 150000 && t.tv_usec < 170000);
    return t;
}
static void options(int fd, int virt) {
    struct timeval t = check_timeo_150ms(fd, SO_RCVTIMEO), bad = {1, 1000000}, check = {0}; socklen_t n = sizeof(t);
    CHECK_ERRNO(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &bad, sizeof(bad)), EDOM);
    bad.tv_usec = -1; CHECK_ERRNO(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &bad, sizeof(bad)), EDOM);
    CHECK_ERRNO(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t) - 1), EINVAL);
    CHECK(!getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &check, &n) && !memcmp(&check, &t, sizeof(t)));
    unsigned char sv[4] = {0, 0, 0, 0x77}; n = 3;
    CHECK(!getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, sv, &n) && n == 3 && sv[3] == 0x77);
    n = 0; CHECK(!getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, sv, &n) && n == 0);
    int64_t pair[2] = {0, 123456}, sp[2] = {0, 150000}; n = sizeof(pair);
    CHECK(!setsockopt(fd, SOL_SOCKET, 66, pair, sizeof(pair)) && !getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, pair, &n) &&
          pair[0] == 0 && pair[1] >= 123456 && pair[1] < 140000 && (!virt || pair[1] == 123456));
    n = sizeof(sp);
    CHECK(!setsockopt(fd, SOL_SOCKET, 67, sp, sizeof(sp)) && !getsockopt(fd, SOL_SOCKET, 67, sp, &n) &&
          sp[0] == 0 && sp[1] >= 150000 && sp[1] < 170000);
    if (virt) {
        int64_t ex[2] = {INT64_MAX, 0}; CHECK_ERRNO(setsockopt(fd, SOL_SOCKET, 66, ex, sizeof(ex)), EINVAL);
        ex[0] = (int64_t)(UINT64_MAX / 1000000); ex[1] = (int64_t)(UINT64_MAX % 1000000); n = sizeof(pair);
        CHECK(!setsockopt(fd, SOL_SOCKET, 66, ex, sizeof(ex)) && !getsockopt(fd, SOL_SOCKET, 66, pair, &n) && !memcmp(pair, ex, sizeof(pair)));
    }
    pair[0] = -1; pair[1] = 0; n = sizeof(pair);
    CHECK(!setsockopt(fd, SOL_SOCKET, 66, pair, sizeof(pair)) && !getsockopt(fd, SOL_SOCKET, 66, pair, &n) && !pair[0] && !pair[1]);
    set_timeo_us(fd, SO_RCVTIMEO, 150000);
}
static void *blocked_reader(void *arg) { char c; CHECK_ERRNO(recv(*(int *)arg, &c, 1, 0), EAGAIN); return NULL; }

static void stream(const char *ip, int virt) {
    int fd = connected(ip, 16400); options(fd, virt);
    char a[8] = {0}, b[8] = {0}; void *fault = mmap_none(4096);
    CHECK(recv(fd, a, 6, MSG_PEEK) == 6 && !memcmp(a, "abcdef", 6) && recv(fd, b, 6, MSG_PEEK) == 6 && !memcmp(a, b, 6));
    FAULT(recv(fd, fault, 3, MSG_PEEK));
    struct sockaddr_in peer; socklen_t asz = sizeof(peer);
    if (virt) FAULT(recvfrom(fd, a, 6, MSG_PEEK, fault, &asz));
    else CHECK(recvfrom(fd, a, 6, MSG_PEEK, fault, &asz) == 6 && asz == 0);
    asz = sizeof(peer);
    CHECK(recvfrom(fd, a, 6, MSG_PEEK, (struct sockaddr *)&peer, &asz) == 6 && !memcmp(a, "abcdef", 6) && asz == (virt ? sizeof(peer) : 0));
    FAULT(recv(fd, fault, 3, 0)); CHECK(recv(fd, a, 3, MSG_PEEK) == 3 && !memcmp(a, "abc", 3));
    struct iovec v[2] = {{a, 2}, {b, 4}}; struct msghdr m = {.msg_iov = v, .msg_iovlen = 2};
    ssize_t got = recvmsg(fd, &m, MSG_PEEK);
    CHECK(got >= 3 && got <= 6 && !memcmp(a, "ab", 2) && !memcmp(b, "cdef", (size_t)got - 2) && m.msg_flags == 0);
    void *saved = v[1].iov_base; v[1].iov_base = fault; FAULT(recvmsg(fd, &m, MSG_PEEK));
    v[1].iov_base = saved; CHECK(recvmsg(fd, &m, MSG_PEEK) == got);
    read_exact(fd, a, 6); CHECK(!memcmp(a, "abcdef", 6) && !munmap(fault, 4096));

    double start = now_sec(); CHECK_ERRNO(recv(fd, a, sizeof(a), MSG_PEEK), EAGAIN); elapsed(start);
    start = now_sec(); CHECK_ERRNO(recv(fd, a, sizeof(a), MSG_DONTWAIT | MSG_PEEK), EAGAIN); CHECK(now_sec() - start < .07);
    set_nonblock(fd, 1); start = now_sec(); CHECK_ERRNO(read(fd, a, sizeof(a)), EAGAIN); CHECK(now_sec() - start < .07);
    set_nonblock(fd, 0);
    struct pollfd p = {.fd = fd, .events = POLLIN}; start = now_sec(); CHECK(poll(&p, 1, 300) == 0 && now_sec() - start >= .22);
    if (virt) {
        set_timeo_us(fd, SO_RCVTIMEO, 350000); pthread_t th; CHECK(!pthread_create(&th, NULL, blocked_reader, &fd));
        usleep(50000); set_timeo_us(fd, SO_RCVTIMEO, 150000); start = now_sec();
        CHECK_ERRNO(recv(fd, a, sizeof(a), 0), EAGAIN); CHECK(now_sec() - start >= .07 && now_sec() - start < .28 && !pthread_join(th, NULL));
    }
    CHECK(send(fd, "P", 1, MSG_NOSIGNAL) == 1); start = now_sec();
    CHECK(recv(fd, a, sizeof(a), 0) == 3 && !memcmp(a, "xyz", 3) && now_sec() - start < .5 &&
          recv(fd, a, sizeof(a), MSG_PEEK) == 0 && read(fd, a, sizeof(a)) == 0);
    if (virt) { CHECK_ERRNO(recv(fd, a, sizeof(a), MSG_WAITALL), EOPNOTSUPP); CHECK_ERRNO(recv(fd, a, sizeof(a), MSG_TRUNC), EOPNOTSUPP); }
    CHECK(!close(fd));
}

static void accept_controls(const char *local) {
    int fd = listen4(local, 16401, 4, 1); set_timeos(fd, 150000);
    double start = now_sec(); CHECK_ERRNO(accept(fd, NULL, NULL), EAGAIN); elapsed(start);
    puts("ACCEPT"); fflush(stdout);
    struct pollfd q = {.fd = fd, .events = POLLIN}; CHECK(poll(&q, 1, 3000) == 1 && (q.revents & POLLIN));
    int alias = dup(fd); CHECK(alias >= 0);
    set_timeo_us(alias, SO_RCVTIMEO, 350000); set_timeo_us(alias, SO_SNDTIMEO, 450000); CHECK(!close(alias));
    int child = accept(fd, NULL, NULL); CHECK(child >= 0);
    check_timeo_150ms(child, SO_RCVTIMEO); check_timeo_150ms(child, SO_SNDTIMEO);
    CHECK(!close(child) && !close(fd));
}

static void reset_controls(const char *ip) {
    int fd = connected(ip, 16402); usleep(250000); char a[8];
    for (int i = 0; i < 2; ++i) CHECK(recv(fd, a, sizeof(a), MSG_PEEK) == 3 && !memcmp(a, "rst", 3));
    CHECK(read(fd, a, sizeof(a)) == 3 && !memcmp(a, "rst", 3));
    CHECK_ERRNO(recv(fd, a, sizeof(a), MSG_PEEK), ECONNRESET);
    CHECK(recv(fd, a, sizeof(a), MSG_PEEK) == 0 && !close(fd));
}

static void send_controls(const char *ip) {
    int fd = connected(ip, 16400); char bytes[65536] = {0}; size_t total = 0; double start;
    for (int i = 0; i < 1024; ++i) {
        start = now_sec(); ssize_t n = send(fd, bytes, sizeof(bytes), MSG_NOSIGNAL);
        if (n < 0) { CHECK(errno == EAGAIN); elapsed(start); break; }
        CHECK(n > 0 && i != 1023); total += (size_t)n;
    }
    CHECK(total > 0); start = now_sec();
    CHECK_ERRNO(send(fd, bytes, sizeof(bytes), MSG_NOSIGNAL | MSG_DONTWAIT), EAGAIN);
    CHECK(now_sec() - start < .07 && !close(fd));
}

int main(int argc, char **argv) {
    CHECK(argc == 4); int virt = !strcmp(argv[3], "virtual"); alarm(20);
    stream(argv[1], virt); accept_controls(argv[2]); reset_controls(argv[1]); send_controls(argv[1]);
    if (virt) {
        int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0); set_timeo_us(fd, SO_SNDTIMEO, 150000);
        struct sockaddr_in a = addr4("10.73.0.99", 16403); double start = now_sec();
        CHECK_ERRNO(connect(fd, (struct sockaddr *)&a, sizeof(a)), EINPROGRESS); elapsed(start);
        CHECK_ERRNO(connect(fd, (struct sockaddr *)&a, sizeof(a)), EALREADY);
        CHECK(get_opt_int(fd, SOL_SOCKET, SO_ERROR) == 0 && !close(fd));
    }
    puts("PASS: stream controls"); return 0;
}
