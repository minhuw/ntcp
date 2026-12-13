// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#ifndef NTCP_TEST_COMMON_H
#define NTCP_TEST_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DIE(msg) do { perror(msg); abort(); } while (0)
#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: CHECK failed: %s (errno=%d: %s)\n", __FILE__, __LINE__, #expr, errno, strerror(errno)); \
        abort(); \
    } \
} while (0)
#define CHECK_ERRNO(expr, err) do { \
    errno = 0; \
    long long ntcp_res_ = (long long)(expr); \
    int ntcp_err_ = errno; \
    if (ntcp_res_ != -1 || ntcp_err_ != (err)) { \
        fprintf(stderr, "%s:%d: CHECK_ERRNO failed: %s returned %lld errno=%d expected=%d\n", \
                __FILE__, __LINE__, #expr, ntcp_res_, ntcp_err_, (err)); \
        abort(); \
    } \
} while (0)
#define FAULT(expr) CHECK_ERRNO(expr, EFAULT)

static inline double now_sec(void) { struct timespec t; CHECK(!clock_gettime(CLOCK_MONOTONIC, &t)); return t.tv_sec + t.tv_nsec / 1e9; }
static inline struct sockaddr_in addr4(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    if (ip) CHECK(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}
static inline void set_nonblock(int fd, int on) { CHECK(!fcntl(fd, F_SETFL, on ? O_NONBLOCK : 0)); }
static inline void set_opt_int(int fd, int lvl, int opt, int val) { CHECK(!setsockopt(fd, lvl, opt, &val, sizeof(val))); }
static inline int get_opt_int(int fd, int lvl, int opt) {
    int v = 0; socklen_t len = sizeof(v); CHECK(!getsockopt(fd, lvl, opt, &v, &len) && len == sizeof(v)); return v;
}
static inline void set_timeo_us(int fd, int opt, long usec) {
    struct timeval t = {.tv_sec = usec / 1000000, .tv_usec = usec % 1000000};
    CHECK(!setsockopt(fd, SOL_SOCKET, opt, &t, sizeof(t)));
}
static inline void set_timeos(int fd, long usec) { set_timeo_us(fd, SO_RCVTIMEO, usec); set_timeo_us(fd, SO_SNDTIMEO, usec); }
static inline int connect4(const char *ip, int port, int flags) {
    int fd = socket(AF_INET, SOCK_STREAM | flags, 0); struct sockaddr_in a = addr4(ip, port);
    CHECK(fd >= 0 && !connect(fd, (struct sockaddr *)&a, sizeof(a))); return fd;
}
static inline int listen4(const char *ip, int port, int backlog, int reuse) {
    int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0);
    if (reuse) set_opt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1);
    struct sockaddr_in a = addr4(ip, port);
    CHECK(!bind(fd, (struct sockaddr *)&a, sizeof(a)) && !listen(fd, backlog)); return fd;
}
static inline void epoll_ctl_u64(int ep, int op, int fd, uint32_t evs, uint64_t data) {
    struct epoll_event ev = {.events = evs, .data.u64 = data}; CHECK(!epoll_ctl(ep, op, fd, &ev));
}
static inline void *mmap_none(size_t len) { void *p = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); CHECK(p != MAP_FAILED); return p; }
static inline void *mmap_guard(size_t valid, size_t page) {
    void *p = mmap(NULL, valid + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED && !mprotect((char *)p + valid, page, PROT_NONE)); return p;
}
static inline void send_all(int fd, const void *buf, size_t len) {
    for (size_t at = 0; at < len;) { ssize_t n = send(fd, (const char *)buf + at, len - at, MSG_NOSIGNAL); if (n < 0 && errno == EINTR) continue; CHECK(n > 0); at += (size_t)n; }
}
static inline void read_exact(int fd, void *buf, size_t len) {
    for (size_t at = 0; at < len;) { ssize_t n = read(fd, (char *)buf + at, len - at); if (n < 0 && errno == EINTR) continue; CHECK(n > 0); at += (size_t)n; }
}
static inline void echo_round(int fd, int server, size_t len, unsigned round) {
    unsigned char *exp = malloc(len), *got = malloc(len); CHECK(exp && got);
    for (size_t i = 0; i < len; ++i) exp[i] = (unsigned char)((i + round) % 251);
    if (server) { read_exact(fd, got, len); CHECK(!memcmp(exp, got, len)); send_all(fd, got, len); }
    else { send_all(fd, exp, len); read_exact(fd, got, len); CHECK(!memcmp(exp, got, len)); }
    free(exp); free(got);
}
static inline void finish_conn(int fd) { char eof; CHECK(!shutdown(fd, SHUT_WR) && recv(fd, &eof, 1, 0) == 0 && !close(fd)); }

#endif
