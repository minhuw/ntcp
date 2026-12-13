// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/uio.h>
#include <sys/wait.h>

int main(void) {
    const char *tmp = getenv("TMPDIR"); char path[4096], buf[16] = {0};
    int w = snprintf(path, sizeof(path), "%s/ntcp-preload-XXXXXX", tmp && *tmp ? tmp : "/tmp");
    CHECK(w > 0 && (size_t)w < sizeof(path));
    int file = mkstemp(path);
    CHECK(file >= 0 && !unlink(path) && write(file, "file", 4) == 4 &&
          lseek(file, 0, SEEK_SET) == 0 && read(file, buf, sizeof(buf)) == 4 && !memcmp(buf, "file", 4));
    int dupfd = fcntl(file, F_DUPFD_CLOEXEC, 0);
    CHECK(dupfd >= 0 && (fcntl(dupfd, F_GETFD) & FD_CLOEXEC) && dup2(file, dupfd) == dupfd &&
          !(fcntl(dupfd, F_GETFD) & FD_CLOEXEC) && !close(dupfd) && !close(file));

    int pair[2], avail = 0; CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair));
    int flags = fcntl64(pair[0], F_GETFL); CHECK(flags >= 0 && !fcntl64(pair[0], F_SETFL, flags | O_NONBLOCK));
    CHECK_ERRNO(read(pair[0], buf, sizeof(buf)), EAGAIN);
    struct iovec vecs[] = {{"ab", 2}, {"cd", 2}}, rvec[] = {{buf, 1}, {buf + 1, 3}};
    CHECK(writev(pair[1], vecs, 2) == 4 && !ioctl(pair[0], FIONREAD, &avail) && avail == 4);
    struct pollfd pfd = {pair[0], POLLIN, 0}; struct timespec zero = {0, 0}; struct timeval tv = {0, 0};
    CHECK(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN) && ppoll(&pfd, 1, &zero, NULL) == 1);
    fd_set rfds; FD_ZERO(&rfds); FD_SET(pair[0], &rfds);
    CHECK(select(pair[0] + 1, &rfds, NULL, NULL, &tv) == 1 && FD_ISSET(pair[0], &rfds));
    FD_ZERO(&rfds); FD_SET(pair[0], &rfds); CHECK(pselect(pair[0] + 1, &rfds, NULL, NULL, &zero, NULL) == 1);

    int ep = epoll_create1(EPOLL_CLOEXEC); CHECK(ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLET | EPOLLONESHOT, .data.u64 = 0xfedcba9876543210ULL}, res;
    CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, pair[0], &ev) &&
          epoll_wait(ep, &res, 1, 100) == 1 && (res.events & EPOLLIN) && res.data.u64 == ev.data.u64 &&
          epoll_wait(ep, &res, 1, 0) == 0 && !epoll_ctl(ep, EPOLL_CTL_MOD, pair[0], &ev) &&
          epoll_pwait(ep, &res, 1, 100, NULL) == 1 && res.data.u64 == ev.data.u64);
    CHECK(recv(pair[0], buf, 4, MSG_PEEK) == 4 && !memcmp(buf, "abcd", 4) && readv(pair[0], rvec, 2) == 4 && !memcmp(buf, "abcd", 4));
    struct msghdr msg = {.msg_iov = vecs, .msg_iovlen = 2}; CHECK(sendmsg(pair[1], &msg, MSG_NOSIGNAL) == 4);
    msg.msg_iov = rvec;
    CHECK(recvmsg(pair[0], &msg, 0) == 4 && !memcmp(buf, "abcd", 4) && !epoll_ctl(ep, EPOLL_CTL_DEL, pair[0], NULL) &&
          !close(ep) && !shutdown(pair[1], SHUT_WR) && read(pair[0], buf, sizeof(buf)) == 0 && !close(pair[0]) && !close(pair[1]));

    int tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), udp = socket(AF_INET, SOCK_DGRAM, 0); CHECK(tcp >= 0 && udp >= 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}; socklen_t len = sizeof(a);
    CHECK(!bind(tcp, (struct sockaddr *)&a, sizeof(a)) && !listen(tcp, 1) && !getsockname(tcp, (struct sockaddr *)&a, &len) &&
          a.sin_port != 0 && !close(tcp) && get_opt_int(udp, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM && !close(udp));

    int pipefd[2], st; CHECK(!pipe(pipefd)); pid_t pid = fork(); CHECK(pid >= 0);
    if (pid == 0) { CHECK(write(pipefd[1], "x", 1) == 1); _exit(0); }
    CHECK(read(pipefd[0], buf, 1) == 1 && buf[0] == 'x' && waitpid(pid, &st, 0) == pid &&
          WIFEXITED(st) && WEXITSTATUS(st) == 0 && !close(pipefd[0]) && !close(pipefd[1]));
    return 0;
}
