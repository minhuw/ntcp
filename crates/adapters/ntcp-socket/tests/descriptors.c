// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/syscall.h>

#define ADD(e, f, fl, d) epoll_ctl_u64((e), EPOLL_CTL_ADD, (f), (fl), (d))
#define MOD(e, f, fl, d) epoll_ctl_u64((e), EPOLL_CTL_MOD, (f), (fl), (d))
#define DEL(e, f) epoll_ctl_u64((e), EPOLL_CTL_DEL, (f), 0, 0)

static int connected(void) { return connect4("10.73.0.1", 16382, SOCK_CLOEXEC); }
static void exchange(int fd) { char c = 'x', out = 0; CHECK(write(fd, &c, 1) == 1 && read(fd, &out, 1) == 1 && out == c); }
static void events(int ep, unsigned bits, int count) {
    struct epoll_event out[8]; int n = epoll_wait(ep, out, 8, 1000); CHECK(n == count);
    unsigned seen = 0; for (int i = 0; i < n; ++i) { CHECK(out[i].events & EPOLLOUT); seen |= 1u << out[i].data.u64; }
    CHECK(seen == bits);
}

int main(int argc, char **argv) {
    int managed = argc == 2 && !strcmp(argv[1], "--virtual"), fd = connected(), alias = dup(fd);
    CHECK(alias >= 0 && alias != fd && fcntl(fd, F_GETFD) == FD_CLOEXEC && fcntl(alias, F_GETFD) == 0);
    set_nonblock(alias, 1); CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
    set_nonblock(fd, 0); CHECK(!(fcntl(alias, F_GETFL) & O_NONBLOCK));
    int clo = fcntl(alias, F_DUPFD_CLOEXEC, 100), plain = fcntl(clo, F_DUPFD, 100);
    CHECK(clo >= 100 && fcntl(clo, F_GETFD) == FD_CLOEXEC && plain >= 100 && fcntl(plain, F_GETFD) == 0 && !close(clo) && !close(plain) && dup2(fd, fd) == fd);
    CHECK_ERRNO(dup3(fd, fd, 0), EINVAL); CHECK_ERRNO(dup2(-1, alias), EBADF); exchange(alias);

    int ep = epoll_create1(EPOLL_CLOEXEC); CHECK(ep >= 0);
    ADD(ep, fd, EPOLLOUT, 1); ADD(ep, alias, EPOLLOUT, 2); events(ep, 6u, 2);
    size_t page = (size_t)sysconf(_SC_PAGESIZE); void *bad = mmap_none(page); char staged = 's';
    CHECK(write(fd, &staged, 1) == 1); FAULT(read(fd, bad, 1)); CHECK(!close(fd));
    staged = 0; CHECK(read(alias, &staged, 1) == 1 && staged == 's'); exchange(alias); events(ep, 6u, 2);
    int reused = connected(); if (reused != fd) CHECK(dup2(reused, fd) == fd && !close(reused));
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = 3}, out[8];
    CHECK_ERRNO(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev), ENOENT);
    ADD(ep, fd, EPOLLOUT, 3); events(ep, 14u, 3); DEL(ep, alias); events(ep, 10u, 2);
    CHECK(!close(alias)); events(ep, 8u, 1);

    MOD(ep, fd, EPOLLOUT | EPOLLONESHOT, 4); FAULT(epoll_wait(ep, bad, 1, 0)); events(ep, 1u << 4, 1); CHECK(!epoll_wait(ep, out, 8, 0));
    MOD(ep, fd, EPOLLOUT | EPOLLONESHOT, 5); events(ep, 1u << 5, 1); CHECK(!epoll_wait(ep, out, 8, 0));
    MOD(ep, fd, EPOLLOUT, 6); events(ep, 1u << 6, 1); events(ep, 1u << 6, 1);
    int one = dup(fd); CHECK(one >= 0);
    ADD(ep, one, EPOLLOUT | EPOLLONESHOT, 8); MOD(ep, fd, EPOLLOUT | EPOLLONESHOT, 9); FAULT(epoll_wait(ep, bad, 2, 0));
    if (managed) { void *p = mmap_guard(page, page); FAULT(epoll_wait(ep, (void *)((char *)p + page - sizeof(ev)), 2, 0)); CHECK(!munmap(p, page * 2)); }
    events(ep, (1u << 8) | (1u << 9), 2); CHECK(!epoll_wait(ep, out, 8, 0));
    MOD(ep, one, EPOLLOUT | EPOLLONESHOT, 10); events(ep, 1u << 10, 1); CHECK(!epoll_wait(ep, out, 8, 0));
    DEL(ep, one); CHECK(!close(one)); MOD(ep, fd, EPOLLOUT, 6); CHECK(!munmap(bad, page));
    int twin = dup(ep); CHECK(twin >= 0 && !close(twin));
    MOD(ep, fd, EPOLLOUT | EPOLLET, 13); events(ep, 1u << 13, 1); CHECK(!epoll_wait(ep, out, 8, 0));
    MOD(ep, fd, EPOLLOUT | EPOLLET, 14); events(ep, 1u << 14, 1); CHECK(!epoll_wait(ep, out, 8, 0));
    MOD(ep, fd, EPOLLOUT, 6); events(ep, 1u << 6, 1); events(ep, 1u << 6, 1);

    int native = eventfd(0, EFD_CLOEXEC); uint64_t val = 1; CHECK(native >= 0);
    ADD(ep, native, EPOLLIN, 7); CHECK(write(native, &val, sizeof(val)) == sizeof(val));
    int n = epoll_wait(ep, out, 8, 1000); unsigned seen = 0; CHECK(n == 2);
    for (int i = 0; i < n; ++i) seen |= 1u << out[i].data.u64;
    CHECK(seen == ((1u << 6) | (1u << 7)) && read(native, &val, sizeof(val)) == sizeof(val));

    if (managed) {
        int mixed = epoll_create1(EPOLL_CLOEXEC); CHECK(mixed >= 0);
        ADD(mixed, fd, EPOLLOUT | EPOLLONESHOT, 11); CHECK(epoll_wait(mixed, out, 2, 0) == 1);
        MOD(mixed, fd, EPOLLOUT | EPOLLONESHOT, 11); ADD(mixed, native, EPOLLIN | EPOLLONESHOT, 12);
        CHECK(write(native, &val, sizeof(val)) == sizeof(val)); bad = mmap_none(page); FAULT(epoll_wait(mixed, bad, 2, 0));
        CHECK(epoll_wait(mixed, out, 2, 0) == 2 && ((1u << out[0].data.u64) | (1u << out[1].data.u64)) == ((1u << 11) | (1u << 12)) && !epoll_wait(mixed, out, 2, 0));
        MOD(mixed, fd, EPOLLOUT | EPOLLONESHOT, 11); MOD(mixed, native, EPOLLIN | EPOLLONESHOT, 12);
        void *p = mmap_guard(page, page); struct epoll_event *end = (void *)((char *)p + page - sizeof(*end));
        CHECK(epoll_wait(mixed, end, 2, 0) == 1 && end->data.u64 == 12 && epoll_wait(mixed, out, 2, 0) == 1 && out[0].data.u64 == 11 && !epoll_wait(mixed, out, 2, 0));
        MOD(mixed, fd, EPOLLOUT | EPOLLONESHOT, 11); MOD(mixed, native, EPOLLIN | EPOLLONESHOT, 12);
        CHECK(epoll_wait(mixed, end, 2, 0) == 1 && end->data.u64 == 11 && epoll_wait(mixed, out, 2, 0) == 1 && out[0].data.u64 == 12);
        CHECK(!munmap(p, page * 2) && !munmap(bad, page) && read(native, &val, sizeof(val)) == sizeof(val) && !close(mixed));
    }

    int target = connected(); CHECK_ERRNO(dup2(-1, target), EBADF); exchange(target);
    CHECK(dup3(fd, target, O_CLOEXEC) == target && fcntl(target, F_GETFD) == FD_CLOEXEC); exchange(target);
    CHECK(dup2(native, target) == target && !fcntl(target, F_GETFD) && write(target, &val, sizeof(val)) == sizeof(val) && read(native, &val, sizeof(val)) == sizeof(val) && dup2(fd, target) == target);
    exchange(target); CHECK(dup2(fd, target) == target);

    struct rlimit saved, lim; CHECK(!getrlimit(RLIMIT_NOFILE, &saved)); lim = saved; lim.rlim_cur = 0; CHECK(!setrlimit(RLIMIT_NOFILE, &lim));
    CHECK_ERRNO(dup(fd), EMFILE); CHECK_ERRNO(dup2(fd, target), EBADF); CHECK(!setrlimit(RLIMIT_NOFILE, &saved)); exchange(target);
    if (managed) {
        enum { ALIASES = 600 }; static int aliases[ALIASES]; int count = 0;
        for (; count < ALIASES; ++count) CHECK((aliases[count] = dup(fd)) >= 0);
        int probe = fcntl(native, F_DUPFD_CLOEXEC, 0); CHECK(probe >= 0 && !close(probe));
        struct rlimit full = saved; full.rlim_cur = (rlim_t)probe; CHECK(!setrlimit(RLIMIT_NOFILE, &full));
        for (int i = 0; i < 16; ++i) { CHECK_ERRNO(dup(fd), EMFILE); CHECK_ERRNO(socket(AF_INET, SOCK_STREAM, 0), EMFILE); }
        CHECK(!setrlimit(RLIMIT_NOFILE, &saved));
        int after = fcntl(native, F_DUPFD_CLOEXEC, 0); CHECK(after == probe && !close(after));
        CHECK_ERRNO(fcntl(fd, F_DUPFD, -1), EINVAL); CHECK_ERRNO(fcntl(fd, F_DUPFD, 0x7fffffff), EINVAL);
        CHECK_ERRNO(dup2(fd, -1), EBADF); CHECK_ERRNO(dup3(fd, target, O_NONBLOCK), EINVAL);
        CHECK(dup2(fd, target) == target); CHECK_ERRNO(dup2(-1, target), EBADF);
        while (count) CHECK(!close(aliases[--count]));
    }
    CHECK(!close(target)); exchange(fd);
    if (managed) CHECK(syscall(SYS_dup2, native, fd) == fd);
    CHECK(!close(fd) && !epoll_wait(ep, out, 8, 0) && !close(ep) && !close(native));
    return 0;
}
