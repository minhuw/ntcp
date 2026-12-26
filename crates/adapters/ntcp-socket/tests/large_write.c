// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <limits.h>
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>
#include <pthread.h>
#include <signal.h>
#include <sys/uio.h>

static volatile sig_atomic_t pipes;
static void broken(int sig) { (void)sig; pipes++; }
static int connection(const char *host) {
    int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0); set_opt_int(fd, SOL_SOCKET, SO_SNDBUF, 1000);
    struct sockaddr_in a = addr4(host, 16405); CHECK(!connect(fd, (struct sockaddr *)&a, sizeof(a))); return fd;
}
static ssize_t send_family(int fd, int f, const void *buf, size_t len, struct iovec *v, int msg_flags) {
    struct msghdr m = {.msg_iov = v, .msg_iovlen = 2};
    return f == 0 ? write(fd, buf, len) : f == 1 ? send(fd, buf, len, 0) :
           f == 2 ? sendto(fd, buf, len, 0, NULL, 0) : f == 3 ? writev(fd, v, 2) : sendmsg(fd, &m, msg_flags);
}
static void phases(int fd, unsigned last, unsigned expected_zc) {
    unsigned stages = 0, zc = 0; char ctrl[512];
    for (double end = now_sec() + 3; now_sec() < end && (stages != 7 || zc != expected_zc);) {
        struct msghdr m = {.msg_control = ctrl, .msg_controllen = sizeof(ctrl)};
        ssize_t n = recvmsg(fd, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
        if (n < 0) { CHECK(errno == EAGAIN); usleep(1000); continue; }
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
            if (c->cmsg_level != SOL_IP || c->cmsg_type != IP_RECVERR) continue;
            struct sock_extended_err *e = (void *)CMSG_DATA(c);
            if (e->ee_origin == SO_EE_ORIGIN_ZEROCOPY) { CHECK(!e->ee_info && !e->ee_data && !zc); zc++; }
            else { CHECK(e->ee_origin == SO_EE_ORIGIN_TIMESTAMPING && e->ee_data == last && e->ee_info <= 2 && !(stages & (1u << e->ee_info))); stages |= 1u << e->ee_info; }
        }
    }
    struct msghdr m = {.msg_control = ctrl, .msg_controllen = sizeof(ctrl)};
    CHECK(stages == 7 && zc == expected_zc); CHECK_ERRNO(recvmsg(fd, &m, MSG_ERRQUEUE | MSG_DONTWAIT), EAGAIN);
}
static unsigned peer_count(int fd) {
    uint32_t count; CHECK(!shutdown(fd, SHUT_WR)); read_exact(fd, &count, sizeof(count)); return ntohl(count);
}
static void *stop_write(void *arg) { usleep(60000); CHECK(!shutdown(*(int *)arg, SHUT_WR)); return NULL; }

int main(int argc, char **argv) {
    CHECK(argc == 2 || (argc == 3 && !strcmp(argv[2], "no-zerocopy"))); alarm(25); signal(SIGPIPE, broken);
    size_t count = 150000, big = 4 * 1024 * 1024; char *bytes = malloc(big); CHECK(bytes);
    for (size_t i = 0; i < big; ++i) bytes[i] = (char)(i % 251);
    for (int f = 0; f < 5; ++f) {
        int fd = connection(argv[1]); struct iovec v[] = {{bytes, 71003}, {bytes + 71003, count - 71003}};
        if (f == 4) {
            set_opt_int(fd, SOL_SOCKET, SO_ZEROCOPY, 1);
            set_opt_int(fd, SOL_SOCKET, SO_TIMESTAMPING, SOF_TIMESTAMPING_TX_SCHED | SOF_TIMESTAMPING_TX_SOFTWARE |
                        SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_TSONLY);
        }
        CHECK(send_family(fd, f, bytes, count, v, MSG_EOR | (argc == 2 ? MSG_ZEROCOPY : 0)) == (ssize_t)count);
        if (f == 4) phases(fd, count - 1, argc == 2);
        CHECK(!close(fd));
    }
    size_t page = (size_t)sysconf(_SC_PAGESIZE), valid = 24 * page; void *map = mmap_guard(valid, page); memset(map, 19, valid);
    for (int vec = 0; vec < 2; ++vec) {
        int fd = connection(argv[1]); struct iovec v[] = {{map, valid}, {(char *)map + valid, page}};
        ssize_t n = vec ? writev(fd, v, 2) : write(fd, map, valid + page); unsigned peer = peer_count(fd);
        CHECK(n > 0 && (size_t)n <= valid && peer == (unsigned)n);
        printf("later %s fault: return=%zd peer=%u\n", vec ? "writev" : "write", n, peer); close(fd);
    }
    const char *names[] = {"write", "send", "sendto", "writev", "sendmsg"};
    for (int f = 0; f < 5; ++f) {
        int fd = connection(argv[1]); struct iovec v[] = {{map, 3}, {(char *)map + valid, 3}};
        CHECK_ERRNO(send_family(fd, f, (char *)map + valid - 2, 6, v, 0), EFAULT);
        unsigned peer = peer_count(fd); CHECK(peer == 0);
        printf("current-chunk %s fault: EFAULT peer=%u\n", names[f], peer); close(fd);
    }
    munmap(map, valid + page);

    int fd = connection(argv[1]), alias = dup(fd); CHECK(alias >= 0);
    set_nonblock(alias, 1); CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
    ssize_t n = send(fd, bytes, count, 0); CHECK(n > 0 && (size_t)n < count);
    for (int i = 0; i < 100; ++i) {
        n = writev(alias, (struct iovec[]){{bytes, count}}, 1);
        if (n < 0) { CHECK(errno == EAGAIN); break; }
        CHECK(i != 99);
    }
    close(alias); close(fd);

    fd = connection(argv[1]); set_timeo_us(fd, SO_SNDTIMEO, 120000);
    double start = now_sec(); n = write(fd, bytes, big); double el = now_sec() - start;
    CHECK(n > 0 && (size_t)n < big && el >= .08 && el < .5);
    printf("timeout prefix=%zd elapsed=%.3f\n", n, el); close(fd);

    size_t huge = ((size_t)INT_MAX & ~(page - 1)) + page;
    map = mmap(NULL, huge, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0); CHECK(map != MAP_FAILED);
    fd = connection(argv[1]); n = send(fd, map, huge, MSG_DONTWAIT); CHECK(n > 0 && (size_t)n < huge);
    close(fd); munmap(map, huge);

    fd = connection(argv[1]); pthread_t th; CHECK(!pthread_create(&th, NULL, stop_write, &fd));
    n = send(fd, bytes, big, 0); CHECK(n > 0 && (size_t)n < big && pipes == 0 && !pthread_join(th, NULL));
    CHECK_ERRNO(send(fd, bytes, 1, 0), EPIPE); CHECK(pipes == 1);
    CHECK_ERRNO(send(fd, bytes, 1, MSG_NOSIGNAL), EPIPE); CHECK(pipes == 1);
    close(fd); free(bytes);
    puts("PASS large scalar/vector sends, faults, timeout, shared flags, cap, SIGPIPE, single timestamp/zerocopy");
}
