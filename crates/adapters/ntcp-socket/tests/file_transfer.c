// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>

static unsigned char data[150000];
static volatile sig_atomic_t broken_pipes;
static void broken_pipe(int sig) { (void)sig; ++broken_pipes; }
static unsigned char stream_byte(uint64_t pos) {
    uint32_t w = (uint32_t)(pos >> 2) ^ 0x9e3779b9u;
    w ^= w >> 16; w *= 0x85ebca6bu; w ^= w >> 13;
    return (unsigned char)(w >> ((pos & 3) * 8));
}
static void close2(int p[2]) { close(p[0]); close(p[1]); }
static void check5(int fd) { unsigned char b[5]; CHECK(read(fd, b, 5) == 5 && !memcmp(b, data, 5)); }

static void freebind_check(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0), alias = dup(fd);
    CHECK(fd >= 0 && alias >= 0 && get_opt_int(fd, SOL_IP, IP_FREEBIND) == 0);
    struct sockaddr_in a = addr4("198.51.100.17", 0), name; socklen_t len = sizeof(name);
    CHECK_ERRNO(bind(fd, (struct sockaddr *)&a, sizeof(a)), EADDRNOTAVAIL);
    unsigned char byte = 1;
    CHECK(!setsockopt(alias, SOL_IP, IP_FREEBIND, &byte, 1) && get_opt_int(fd, SOL_IP, IP_FREEBIND) == 1);
    set_opt_int(fd, SOL_IP, IP_FREEBIND, 0);
    CHECK_ERRNO(bind(fd, (struct sockaddr *)&a, sizeof(a)), EADDRNOTAVAIL);
    set_opt_int(alias, SOL_IP, IP_FREEBIND, 1);
    CHECK(!bind(fd, (struct sockaddr *)&a, sizeof(a)) && !listen(fd, 1) &&
          !getsockname(fd, (struct sockaddr *)&name, &len) && name.sin_addr.s_addr == a.sin_addr.s_addr && name.sin_port != 0);
    close(alias); close(fd);
}

struct bridge { int in, out; ssize_t result; };
static void *bridge(void *arg) { struct bridge *b = arg; b->result = splice(b->in, NULL, b->out, NULL, 5, 0); return NULL; }
struct release_pipe { int fd, drain; };
static void *release_pipe(void *arg) {
    struct release_pipe *p = arg; unsigned char bytes[4096]; usleep(200000);
    if (p->drain) CHECK(read(p->fd, bytes, sizeof(bytes)) == sizeof(bytes));
    else CHECK(write(p->fd, data, 5) == 5);
    return NULL;
}
static size_t fill_pipe(int p[2], unsigned char fill_byte) {
    CHECK(!pipe2(p, O_NONBLOCK));
    unsigned char marker[4096]; memset(marker, fill_byte, sizeof(marker));
    size_t fill = 0; ssize_t n;
    while ((n = write(p[1], marker, sizeof(marker))) > 0) fill += (size_t)n;
    CHECK(errno == EAGAIN && fill >= sizeof(marker));
    return fill;
}
static void drain_pipe(int p0, size_t n) {
    unsigned char buf[4096];
    while (n) { size_t c = n < sizeof(buf) ? n : sizeof(buf); read_exact(p0, buf, c); n -= c; }
}
static void cancellation_check(void) {
    int p[2], s[2]; CHECK(!pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, s));
    struct bridge b = {p[0], s[0], -1}; pthread_t th; void *res;
    CHECK(!pthread_create(&th, NULL, bridge, &b)); usleep(50000);
    CHECK(!pthread_cancel(th) && !pthread_join(th, &res) && res == PTHREAD_CANCELED);
    close2(p); close2(s);
}

int main(int argc, char **argv) {
    CHECK(argc == 2); signal(SIGPIPE, broken_pipe);
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = i % 251;
    freebind_check(); cancellation_check();
    int file = memfd_create("ntcp-file-transfer", MFD_CLOEXEC);
    CHECK(file >= 0 && write(file, data, sizeof(data)) == sizeof(data));

    for (int test = 0; test < 26; ++test) {
        fprintf(stderr, "transfer case %d\n", test);
        int fd = connect4(argv[1], 16406, 0);
        if (test == 0) CHECK(!ftruncate(file, 5));
        if (test == 2) CHECK(pwrite(file, data, sizeof(data), 0) == sizeof(data));
        CHECK(lseek(file, 0, SEEK_SET) == 0);
        if (test == 0) {
            CHECK(sendfile(fd, file, NULL, 5) == 5 && lseek(file, 0, SEEK_CUR) == 5);
        } else if (test == 1) {
            off_t off = 0;
            CHECK(sendfile(fd, file, &off, 5) == 5 && off == 5 && lseek(file, 0, SEEK_CUR) == 0);
            off = 5; CHECK(sendfile(fd, file, &off, 5) == 0 && off == 5);
            CHECK_ERRNO(sendfile(fd, file, &off, SIZE_MAX), EINVAL); CHECK(off == 5);
            off = -1; CHECK_ERRNO(sendfile(fd, file, &off, 5), EINVAL); CHECK(off == -1);
        } else if (test == 2 || test == 3) {
            int alias = dup(fd), fa = dup(file); CHECK(alias >= 0 && fa >= 0 && dup2(fa, fd) == fd);
            for (off64_t off = 0; off < (off64_t)sizeof(data);) {
                ssize_t n = sendfile64(alias, fa, test == 2 ? &off : NULL, test == 2 ? (size_t)INT64_MAX : sizeof(data) - (size_t)off);
                CHECK(n > 0); if (test == 3) off += n;
            }
            CHECK(lseek(file, 0, SEEK_CUR) == (test == 2 ? 0 : (off_t)sizeof(data)));
            close(fd); fd = alias; close(fa);
        } else if (test == 4) {
            FAULT(sendfile(fd, file, (off_t *)(uintptr_t)1, 5));
            CHECK(lseek(file, 0, SEEK_CUR) == 0 && sendfile(fd, file, NULL, 5) == 5);
        } else if (test == 5) {
            int p[2]; off64_t off = 0; CHECK(!pipe(p));
            CHECK_ERRNO(splice(p[0], &off, fd, NULL, 1, SPLICE_F_NONBLOCK), ESPIPE);
            CHECK_ERRNO(splice(p[0], NULL, fd, &off, 1, SPLICE_F_NONBLOCK), EINVAL);
            FAULT(splice(p[0], NULL, fd, (off64_t *)(uintptr_t)1, 1, SPLICE_F_NONBLOCK));
            CHECK_ERRNO(splice(p[1], NULL, fd, NULL, 1, SPLICE_F_NONBLOCK), EBADF);
            CHECK_ERRNO(splice(fd, NULL, p[0], NULL, 1, SPLICE_F_NONBLOCK), EBADF);
            CHECK_ERRNO(splice(p[0], NULL, fd, NULL, 1, SPLICE_F_NONBLOCK), EAGAIN);
            CHECK_ERRNO(splice(p[0], NULL, fd, NULL, 1, 0x80000000), EINVAL);
            for (size_t at = 0; at < sizeof(data);) {
                size_t chunk = sizeof(data) - at; if (chunk > 4096) chunk = 4096;
                CHECK(write(p[1], data + at, chunk) == (ssize_t)chunk);
                for (size_t sent = 0; sent < chunk;) { ssize_t n = splice(p[0], NULL, fd, NULL, chunk - sent, SPLICE_F_MORE); CHECK(n > 0); sent += (size_t)n; }
                at += chunk;
            }
            close(p[1]); CHECK(splice(p[0], NULL, fd, NULL, 1, 0) == 0 && fcntl(p[0], F_GETFL) == O_RDONLY); close(p[0]);
        } else if (test == 6 || test == 7) {
            set_opt_int(fd, SOL_SOCKET, SO_SNDBUF, 4096); set_nonblock(fd, 1);
            int p[2], blocked = 0; off_t off = 0; CHECK(!pipe(p));
            for (size_t acc = 0; acc < sizeof(data);) {
                ssize_t n;
                if (test == 6) { off_t b = off; n = sendfile(fd, file, &off, sizeof(data) - acc); if (n < 0) CHECK(off == b); }
                else {
                    int q, a; CHECK(!ioctl(p[0], FIONREAD, &q));
                    if (!q) { size_t c = sizeof(data) - acc; if (c > 4096) c = 4096; CHECK(write(p[1], data + acc, c) == (ssize_t)c); q = (int)c; }
                    n = splice(p[0], NULL, fd, NULL, (size_t)q, SPLICE_F_NONBLOCK);
                    if (n < 0) CHECK(!ioctl(p[0], FIONREAD, &a) && a == q);
                }
                if (n < 0) { CHECK(errno == EAGAIN); ++blocked; usleep(1000); } else { CHECK(n > 0); acc += (size_t)n; }
            }
            CHECK(blocked > 0); close2(p);
        } else if (test == 8) {
            int p[2]; size_t fill = fill_pipe(p, 0xfe); usleep(100000);
            CHECK_ERRNO(splice(fd, NULL, p[1], NULL, 5, SPLICE_F_NONBLOCK), EAGAIN);
            drain_pipe(p[0], 4096); fill -= 4096;
            ssize_t first = splice(fd, NULL, p[1], NULL, sizeof(data), SPLICE_F_NONBLOCK);
            CHECK(first > 0 && first <= 4096); drain_pipe(p[0], fill);
            unsigned char buf[65536]; read_exact(p[0], buf, (size_t)first); CHECK(!memcmp(buf, data, (size_t)first));
            for (size_t rec = (size_t)first; rec < sizeof(data);) {
                ssize_t n = splice(fd, NULL, p[1], NULL, sizeof(data) - rec, 0);
                if (n < 0) { CHECK(errno == EAGAIN); usleep(1000); continue; }
                CHECK(n > 0); read_exact(p[0], buf, (size_t)n); CHECK(!memcmp(buf, data + rec, (size_t)n)); rec += (size_t)n;
            }
            CHECK(fcntl(p[1], F_GETFL) & O_NONBLOCK); close2(p);
        } else if (test == 9 || test == 10) {
            if (test == 9) set_nonblock(fd, 1);
            int p[2]; CHECK(!pipe(p));
            struct bridge b = {test == 9 ? p[0] : fd, test == 9 ? fd : p[1], -1}; pthread_t th;
            CHECK(!pthread_create(&th, NULL, bridge, &b)); usleep(100000);
            int dummy = open("/dev/null", O_RDWR); CHECK(dummy >= 0 && dup2(dummy, fd) == fd && dup2(dummy, test == 9 ? p[0] : p[1]) >= 0);
            if (test == 9) CHECK(write(p[1], data, 5) == 5);
            CHECK(!pthread_join(th, NULL) && b.result == 5);
            if (test == 10) check5(p[0]);
            close(dummy); close2(p); close(fd); continue;
        } else if (test == 11) {
            int p[2], q; CHECK(!pipe(p)); set_timeo_us(fd, SO_SNDTIMEO, 60000);
            struct release_pipe rel = {p[1], 0}; pthread_t th; CHECK(!pthread_create(&th, NULL, release_pipe, &rel));
            double begin = now_sec();
            CHECK(splice(p[0], NULL, fd, NULL, 5, 0) == 5 && now_sec() - begin >= .15 && !pthread_join(th, NULL));
            CHECK_ERRNO(splice(p[0], NULL, fd, NULL, 5, SPLICE_F_NONBLOCK), EAGAIN);
            CHECK(!shutdown(fd, SHUT_WR) && write(p[1], data, 5) == 5);
            sig_atomic_t before = broken_pipes;
            CHECK_ERRNO(splice(p[0], NULL, fd, NULL, 5, 0), EPIPE); CHECK(broken_pipes == before + 1);
            CHECK_ERRNO(sendfile(fd, file, NULL, 5), EPIPE);
            CHECK(broken_pipes == before + 2 && lseek(file, 0, SEEK_CUR) == 0 && !ioctl(p[0], FIONREAD, &q) && q == 5);
            close2(p);
        } else if (test == 12) {
            off_t *off = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            CHECK(off != MAP_FAILED); *off = 0; CHECK(!mprotect(off, 4096, PROT_READ));
            FAULT(sendfile(fd, file, off, 5)); CHECK(*off == 0 && lseek(file, 0, SEEK_CUR) == 0 && !munmap(off, 4096));
            FAULT(sendfile(fd, file, (off_t *)(uintptr_t)1, 0));
        } else if (test == 13) {
            int p[2]; CHECK(!pipe(p)); close(p[0]); usleep(100000);
            sig_atomic_t before = broken_pipes;
            CHECK_ERRNO(splice(fd, NULL, p[1], NULL, 5, 0), EPIPE); CHECK(broken_pipes == before + 1);
            check5(fd); close(p[1]);
        } else if (test == 14) {
            int p[2]; size_t fill = fill_pipe(p, 0xfe); set_nonblock(p[1], 0); set_nonblock(fd, 1); usleep(100000);
            struct bridge b = {fd, p[1], -1}; pthread_t th; CHECK(!pthread_create(&th, NULL, bridge, &b)); usleep(100000);
            drain_pipe(p[0], 4096); CHECK(!pthread_join(th, NULL) && b.result == 5);
            drain_pipe(p[0], fill - 4096); check5(p[0]); CHECK(fcntl(p[1], F_GETFL) == O_WRONLY); close2(p);
        } else if (test == 15 || test == 16) {
            unsigned char ready, buf[4096]; CHECK(read(fd, &ready, 1) == 1); set_opt_int(fd, SOL_SOCKET, SO_SNDBUF, 4096);
            uint64_t total_sent = 0, filled_at = UINT64_MAX;
            double begin = now_sec();
            do {
                if (filled_at != total_sent) {
                    for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = stream_byte(total_sent + i);
                    filled_at = total_sent;
                }
                ssize_t n = send(fd, buf, sizeof(buf), MSG_DONTWAIT);
                if (n < 0) { CHECK(errno == EAGAIN); usleep(1000); }
                else { CHECK(n > 0); total_sent += (uint64_t)n; }
            } while (now_sec() - begin < .3);
            CHECK(total_sent > 0);
            if (filled_at != total_sent) {
                for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = stream_byte(total_sent + i);
            }
            CHECK_ERRNO(send(fd, buf, sizeof(buf), MSG_DONTWAIT), EAGAIN);
            int p[2]; CHECK(!pipe2(p, test == 16 ? O_NONBLOCK : 0) && write(p[1], data, 5) == 5);
            begin = now_sec(); ssize_t sent = splice(p[0], NULL, fd, NULL, 5, test == 15 ? SPLICE_F_NONBLOCK : 0);
            fprintf(stderr, "saturated case %d: total_sent=%llu result %zd errno %d elapsed %.3f\n",
                    test, (unsigned long long)total_sent, sent, errno, now_sec() - begin);
            CHECK(sent == 5 && now_sec() - begin >= .1); close2(p);
            unsigned char trailer[8];
            for (int i = 0; i < 8; ++i) trailer[i] = (unsigned char)(total_sent >> (i * 8));
            send_all(fd, trailer, sizeof(trailer));
        } else if (test == 17) {
            int p[2]; size_t fill = fill_pipe(p, 0); set_nonblock(p[1], 0); set_timeo_us(fd, SO_RCVTIMEO, 120000);
            struct release_pipe rel = {p[0], 1}; pthread_t th; CHECK(!pthread_create(&th, NULL, release_pipe, &rel));
            double begin = now_sec();
            CHECK(splice(fd, NULL, p[1], NULL, 5, 0) == 5 && now_sec() - begin >= .2 && !pthread_join(th, NULL));
            drain_pipe(p[0], fill - 4096); check5(p[0]); close2(p);
        } else {
            int combo = test - 18, p[2]; CHECK(!pipe2(p, combo & 2 ? O_NONBLOCK : 0));
            if (combo & 4) set_nonblock(fd, 1);
            double begin = now_sec(); ssize_t n = splice(fd, NULL, p[1], NULL, 5, combo & 1 ? SPLICE_F_NONBLOCK : 0);
            if (combo & 4) { CHECK(n == -1 && errno == EAGAIN && now_sec() - begin < .15); set_nonblock(fd, 0); CHECK(splice(fd, NULL, p[1], NULL, 5, 0) == 5); }
            else CHECK(n == 5 && now_sec() - begin >= .15);
            check5(p[0]); close2(p);
        }
        if (test != 11) CHECK(!shutdown(fd, SHUT_WR));
        unsigned char byte; while (read(fd, &byte, 1) > 0) {}
        close(fd);
    }
    close(file); return 0;
}
