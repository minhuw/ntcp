// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <dirent.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/uio.h>
#include <sys/wait.h>

static void *bad = (void *)4096;
#ifndef IPV6_UNICAST_HOPS
#define IPV6_UNICAST_HOPS 16
#endif
#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 26
#endif
#ifndef IPV6_RECVPKTINFO
#define IPV6_RECVPKTINFO 49
#endif
#ifndef IPV6_RECVTCLASS
#define IPV6_RECVTCLASS 66
#endif
#ifndef IPV6_TCLASS
#define IPV6_TCLASS 67
#endif

static void check_sockopt_abi(int fd4, int fd6) {
    const void *null_opt = NULL;
    int def_ttl = get_opt_int(fd4, IPPROTO_IP, IP_TTL);
    CHECK(def_ttl >= 1 && def_ttl <= 255);

    unsigned char zero4[4] = {0, 0, 0, 0}, ff4[4] = {0xff, 0xff, 0xff, 0xff};
    CHECK_ERRNO(setsockopt(fd4, IPPROTO_IP, IP_TTL, ff4, 0), EINVAL);
    CHECK_ERRNO(setsockopt(fd4, IPPROTO_IP, IP_TTL, null_opt, 0), EINVAL);
    for (socklen_t ol = 1; ol <= 3; ++ol) {
        CHECK_ERRNO(setsockopt(fd4, IPPROTO_IP, IP_TTL, zero4, ol), EINVAL);
        FAULT(setsockopt(fd4, IPPROTO_IP, IP_TTL, null_opt, ol));
        FAULT(setsockopt(fd4, IPPROTO_IP, IP_TTL, bad, ol));
        unsigned char ttl[4] = {(unsigned char)(40 + ol), 0xaa, 0xbb, 0xcc};
        CHECK(!setsockopt(fd4, IPPROTO_IP, IP_TTL, ttl, ol));
        CHECK(get_opt_int(fd4, IPPROTO_IP, IP_TTL) == (int)(40 + ol));
        CHECK(!setsockopt(fd4, IPPROTO_IP, IP_TTL, ff4, ol));
        CHECK(get_opt_int(fd4, IPPROTO_IP, IP_TTL) == 255);
    }
    FAULT(setsockopt(fd4, IPPROTO_IP, IP_TTL, null_opt, 4));
    int bad_ttls[3] = {-2, 0, 256};
    for (int i = 0; i < 3; ++i) CHECK_ERRNO(setsockopt(fd4, IPPROTO_IP, IP_TTL, &bad_ttls[i], 4), EINVAL);
    int neg1 = -1, v77 = 77;
    CHECK(!setsockopt(fd4, IPPROTO_IP, IP_TTL, &neg1, 4) && get_opt_int(fd4, IPPROTO_IP, IP_TTL) == def_ttl);
    CHECK(!setsockopt(fd4, IPPROTO_IP, IP_TTL, &v77, 4));

    socklen_t reqs[6] = {0, 1, 2, 3, 4, 8};
    for (int i = 0; i < 6; ++i) {
        unsigned char buf[8]; memset(buf, 0xa5, sizeof(buf));
        socklen_t olen = reqs[i];
        CHECK(!getsockopt(fd4, IPPROTO_IP, IP_TTL, buf, &olen));
        if (reqs[i] == 0) {
            CHECK(olen == 0 && buf[0] == 0xa5);
        } else if (reqs[i] < 4) {
            CHECK(olen == 1 && buf[0] == 77 && buf[1] == 0xa5 && buf[2] == 0xa5);
        } else {
            int out = 0; memcpy(&out, buf, 4);
            CHECK(olen == 4 && out == 77 && buf[4] == 0xa5);
        }
    }

    int v6_opts[5][2] = {
        {IPV6_UNICAST_HOPS, 37},
        {IPV6_RECVTCLASS, 1},
        {IPV6_RECVPKTINFO, 1},
        {IPV6_TCLASS, 0x28},
        {IPV6_V6ONLY, 1},
    };
    for (int i = 0; i < 5; ++i) {
        int opt = v6_opts[i][0], nz = v6_opts[i][1];
        CHECK(!setsockopt(fd6, IPPROTO_IPV6, opt, &nz, 4) && get_opt_int(fd6, IPPROTO_IPV6, opt) == nz);
        CHECK_ERRNO(setsockopt(fd6, IPPROTO_IPV6, opt, null_opt, 3), EINVAL);
        FAULT(setsockopt(fd6, IPPROTO_IPV6, opt, bad, 4));
        CHECK(!setsockopt(fd6, IPPROTO_IPV6, opt, null_opt, 4) && get_opt_int(fd6, IPPROTO_IPV6, opt) == 0);
    }
    CHECK(!setsockopt(fd4, IPPROTO_IP, IP_TTL, &neg1, 4) && get_opt_int(fd4, IPPROTO_IP, IP_TTL) == def_ttl);
}
/* Runtime lengths and visible local object sizes really emit the fortify ABI. */
__attribute__((noinline)) static ssize_t checked_recv(int fd, size_t n) { char b[8]; return recv(fd, b, n, MSG_DONTWAIT); }
__attribute__((noinline)) static ssize_t checked_recvfrom(int fd, size_t n) { char b[8]; return recvfrom(fd, b, n, MSG_DONTWAIT, NULL, NULL); }
__attribute__((noinline)) static int checked_poll(int fd, nfds_t n) { struct pollfd p[1] = {{fd, POLLIN, 0}}; return poll(p, n, 0); }
__attribute__((noinline)) static int checked_ppoll(int fd, nfds_t n) { struct pollfd p[1] = {{fd, POLLIN, 0}}; struct timespec t = {0}; return ppoll(p, n, &t, NULL); }
__attribute__((noinline)) static ssize_t checked_read(int fd, size_t n) { char b[8]; return read(fd, b, n); }

static void fortify(int fd) {
    volatile size_t valid = 0;
    CHECK(!checked_recv(fd, valid) && !checked_recvfrom(fd, valid) && !checked_read(fd, valid));
    valid = 1; CHECK(checked_poll(fd, valid) >= 0 && checked_ppoll(fd, valid) >= 0);
    for (int i = 0; i < 5; ++i) {
        pid_t pid = fork(); CHECK(pid >= 0);
        if (!pid) {
            volatile size_t big = 9;
            if (i == 0) (void)checked_recv(fd, big); else if (i == 1) (void)checked_recvfrom(fd, big);
            else if (i == 2) (void)checked_poll(fd, big); else if (i == 3) (void)checked_ppoll(fd, big); else (void)checked_read(fd, big);
            _exit(99);
        }
        int st; CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT);
    }
}

static void native(void) {
    int pipes[2], pair[2], ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(!pipe(pipes) && ep >= 0);
    for (int i = 0; i < 2; ++i) {
        int owner = i ? -getpgrp() : getpid(); CHECK(!fcntl(pipes[0], F_SETOWN, owner));
        errno = ECHILD; CHECK(fcntl(pipes[0], F_GETOWN) == owner && errno == ECHILD);
        errno = ECHILD; CHECK(fcntl64(pipes[0], F_GETOWN) == owner && errno == ECHILD);
    }
    struct timespec zero = {0}; struct timeval tv = {0};
    FAULT(select(1, bad, NULL, NULL, NULL)); FAULT(poll(bad, 1, 0));
    FAULT(ppoll(bad, 1, &zero, NULL)); FAULT(pselect(1, bad, NULL, NULL, &zero, NULL));
    FAULT(write(pipes[1], bad, 1)); FAULT(writev(pipes[1], bad, 1));
    CHECK(write(pipes[1], "x", 1) == 1); FAULT(read(pipes[0], bad, 1));
    struct pollfd *large = calloc(4097, sizeof(*large)); void *lset = calloc(1, 256); CHECK(large && lset);
    for (size_t i = 0; i < 4097; ++i) large[i].fd = -1;
    CHECK(!poll(large, 4097, 0) && !ppoll(large, 4097, &zero, NULL) && !select(2048, lset, NULL, NULL, &tv) && !pselect(2048, lset, NULL, NULL, &zero, NULL));
    free(large); free(lset);
    CHECK_ERRNO(epoll_wait(ep, bad, 0, 0), EINVAL);
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && write(pair[1], "x", 1) == 1);
    fortify(pair[0]);
    int n4 = socket(AF_INET, SOCK_STREAM, 0), n6 = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(n4 >= 0 && n6 >= 0);
    check_sockopt_abi(n4, n6);
    close(n6); close(n4);
    close(pair[0]); close(pair[1]); close(ep); close(pipes[0]); close(pipes[1]);
}

static int descriptors(void) {
    DIR *d = opendir("/proc/self/fd"); CHECK(d); int n = 0; while (readdir(d)) ++n; CHECK(!closedir(d)); return n;
}

static void virtual_socket(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0), fd6 = socket(AF_INET6, SOCK_STREAM, 0), ep = epoll_create1(0), one = 1, avail = 0; CHECK(fd >= 0 && fd6 >= 0 && ep >= 0);
    check_sockopt_abi(fd, fd6);
    CHECK(!close(fd6));
    socklen_t len = sizeof(struct sockaddr_in); struct sockaddr_in addr = {0};
    FAULT(bind(fd, bad, sizeof(addr))); FAULT(connect(fd, bad, sizeof(addr)));
    FAULT(getsockname(fd, bad, &len)); FAULT(getsockname(fd, (void *)&addr, bad));
    FAULT(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, bad, 4));
    FAULT(ioctl(fd, FIONBIO, bad)); FAULT(ioctl(fd, FIONREAD, bad));
    /* Unconnected TCP send matches Linux EPIPE + SIGPIPE precedence over EFAULT. */
    void (*old_pipe)(int) = signal(SIGPIPE, SIG_DFL); CHECK(old_pipe != SIG_ERR);
    sigset_t pipe_mask, old_mask; struct timespec zero_ts = {0};
    CHECK(!sigemptyset(&pipe_mask) && !sigaddset(&pipe_mask, SIGPIPE) && !sigprocmask(SIG_BLOCK, &pipe_mask, &old_mask));
    CHECK_ERRNO(write(fd, bad, 1), EPIPE); CHECK(sigtimedwait(&pipe_mask, NULL, &zero_ts) == SIGPIPE);
    CHECK_ERRNO(send(fd, bad, 1, MSG_NOSIGNAL), EPIPE); CHECK_ERRNO(sigtimedwait(&pipe_mask, NULL, &zero_ts), EAGAIN);
    CHECK(!sigprocmask(SIG_SETMASK, &old_mask, NULL) && signal(SIGPIPE, old_pipe) != SIG_ERR);
    FAULT(writev(fd, bad, 1)); FAULT(readv(fd, bad, 1));
    FAULT(sendmsg(fd, bad, 0)); FAULT(recvmsg(fd, bad, 0)); FAULT(poll(bad, 1, 0));
    FAULT(select(fd + 1, bad, NULL, NULL, NULL)); FAULT(pselect(fd + 1, bad, NULL, NULL, NULL, NULL));
    FAULT(epoll_ctl(ep, EPOLL_CTL_ADD, fd, bad));
    size_t page = (size_t)sysconf(_SC_PAGESIZE); char *mem = mmap_guard(page, page);
    FAULT(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, mem + page - 2, 4));
    memcpy(mem + 1, &one, 4); len = 4;
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, mem + 1, 4) && !getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, mem + 1, &len) && !memcmp(mem + 1, &one, 4));
    volatile size_t malicious = SIZE_MAX; struct iovec huge[2] = {{mem, SIZE_MAX}, {mem, 1}};
    CHECK_ERRNO(write(fd, mem, malicious), EINVAL); CHECK_ERRNO(writev(fd, huge, 2), EINVAL);
    struct pollfd pf = {fd, POLLIN, 0}; memcpy(mem, &pf, sizeof(pf)); CHECK(!mprotect(mem, page, PROT_READ)); len = 4;
    FAULT(getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, mem, &len)); FAULT(ioctl(fd, FIONREAD, mem)); FAULT(poll((void *)mem, 1, 0));
    CHECK(!mprotect(mem, page, PROT_READ | PROT_WRITE));

    addr = addr4("10.73.0.1", 16380); CHECK(!connect(fd, (void *)&addr, sizeof(addr)) && poll(&pf, 1, 5000) == 1);
    FAULT(write(fd, bad, 1)); FAULT(send(fd, bad, 1, MSG_NOSIGNAL)); FAULT(write(fd, mem + page - 2, 6));
    struct iovec bad_wv = {bad, 1}; struct msghdr bad_wmsg = {.msg_iov = &bad_wv, .msg_iovlen = 1};
    FAULT(writev(fd, &bad_wv, 1)); FAULT(sendmsg(fd, &bad_wmsg, MSG_NOSIGNAL));
    epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN, 123); FAULT(epoll_wait(ep, bad, 1, 0));
    volatile size_t valid = 0; CHECK(!checked_recv(fd, valid) && !checked_recvfrom(fd, valid) && !checked_read(fd, valid));
    valid = 1; CHECK(checked_poll(fd, valid) == 1); CHECK_ERRNO(checked_ppoll(fd, valid), EOPNOTSUPP);
    FAULT(recv(fd, bad, 6, 0)); CHECK(!ioctl(fd, FIONREAD, &avail) && avail >= 6);
    FAULT(read(fd, mem + page - 2, 6)); CHECK(!mprotect(mem, page, PROT_READ)); FAULT(recv(fd, mem, 6, 0));
    struct iovec v[2] = {{&avail, 2}, {bad, 4}}; struct msghdr msg = {.msg_iov = v, .msg_iovlen = 2};
    FAULT(readv(fd, v, 2)); FAULT(recvmsg(fd, &msg, 0));
    char bytes[8] = {0}; struct iovec good = {bytes, 6}; struct msghdr ro = {.msg_iov = &good, .msg_iovlen = 1};
    CHECK(!mprotect(mem, page, PROT_READ | PROT_WRITE)); memcpy(mem, &ro, sizeof(ro)); CHECK(!mprotect(mem, page, PROT_READ));
    FAULT(recvmsg(fd, (void *)mem, 0)); CHECK(!memcmp(bytes, "abcdef", 6)); /* Partial copyout is allowed; stream isn't consumed. */
    FAULT(recvfrom(fd, bytes, 6, 0, bad, &len)); CHECK(read(fd, bytes, 6) == 6 && !memcmp(bytes, "abcdef", 6));
    int listener = listen4("10.73.0.2", 16381, 8, 0), before = descriptors(); len = sizeof(addr);
    FAULT(accept4(listener, bad, &len, 0)); CHECK(descriptors() == before && !close(listener));
    native(); munmap(mem, page * 2); close(ep); CHECK(!close(fd));
}

int main(int argc, char **argv) {
    (void)argv; struct rlimit core = {0}; CHECK(!setrlimit(RLIMIT_CORE, &core)); alarm(15);
    if (argc > 1) virtual_socket(); else native();
    puts("ABI safety: PASS"); return 0;
}
