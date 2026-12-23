// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
// Blocking and readiness semantics, one case per run. The same binary runs on the
// kernel's TCP and on ntcp, so every CHECK is one that Linux itself passes.
// The peer is linux_semantics.py: it takes the orders that tell() prints.
#include "common.h"
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>

enum { PEER_PORT = 16410 };
static const char *peer_ip, *local_ip;

static void tell(const char *format, ...) {
    va_list ap; va_start(ap, format); vprintf(format, ap); va_end(ap); putchar('\n'); fflush(stdout);
}

// A call that may block for ever on a broken build, run aside so that it is named when it does.
struct aside { pthread_t thread; const char *what; long (*call)(void *); void *arg; long result; int error; atomic_int done; };
static void *aside_main(void *p) {
    struct aside *a = p; errno = 0; a->result = a->call(a->arg); a->error = errno; atomic_store(&a->done, 1); return NULL;
}
static void aside_start(struct aside *a, const char *what, long (*call)(void *), void *arg) {
    a->what = what; a->call = call; a->arg = arg; atomic_store(&a->done, 0);
    CHECK(!pthread_create(&a->thread, NULL, aside_main, a));
}
static long aside_join(struct aside *a, int ms) {
    struct timespec until; CHECK(!clock_gettime(CLOCK_REALTIME, &until));
    until.tv_sec += ms / 1000; until.tv_nsec += ms % 1000 * 1000000L;
    if (until.tv_nsec >= 1000000000L) { until.tv_nsec -= 1000000000L; ++until.tv_sec; }
    if (pthread_timedjoin_np(a->thread, NULL, &until)) { fprintf(stderr, "%s: still blocked after %d ms\n", a->what, ms); abort(); }
    errno = a->error; return a->result;
}

static long recv_one(void *fd) { char byte; return recv(*(int *)fd, &byte, 1, 0); }

static long errqueue(void *arg) {
    int *call = arg; char control[256]; struct msghdr m = {.msg_control = control, .msg_controllen = sizeof(control)};
    return recvmsg(call[0], &m, MSG_ERRQUEUE | call[1]);
}
// The error queue has its own lock on Linux: a blocked reader never delays it.
static void errqueue_beside_reader(void) {
    int fd = connect4(peer_ip, PEER_PORT, 0); struct aside reader, queue;
    aside_start(&reader, "recv", recv_one, &fd); usleep(100000);
    for (int i = 0; i < 2; ++i) {
        int call[2] = {fd, i ? MSG_DONTWAIT : 0};
        aside_start(&queue, i ? "recvmsg(MSG_ERRQUEUE | MSG_DONTWAIT)" : "recvmsg(MSG_ERRQUEUE)", errqueue, call);
        CHECK_ERRNO(aside_join(&queue, 2000), EAGAIN);
    }
    set_opt_int(fd, SOL_SOCKET, SO_TIMESTAMPING, SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_OPT_TSONLY);
    CHECK(send(fd, "x", 1, 0) == 1);
    struct pollfd p = {.fd = fd}; CHECK(poll(&p, 1, 2000) == 1 && p.revents == POLLERR);
    int call[2] = {fd, 0}; aside_start(&queue, "recvmsg(MSG_ERRQUEUE) with a record", errqueue, call);
    CHECK(aside_join(&queue, 2000) == 0 && !atomic_load(&reader.done));
    tell("send 0 1 0"); CHECK(aside_join(&reader, 2000) == 1 && !close(fd));
}

static const struct { const char *name; void (*run)(void); } CASES[] = {
    {"errqueue_beside_reader", errqueue_beside_reader},
};

int main(int argc, char **argv) {
    CHECK(argc == 4); peer_ip = argv[1]; local_ip = argv[2]; alarm(60); (void)local_ip;
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); ++i)
        if (!strcmp(CASES[i].name, argv[3])) { CASES[i].run(); tell("done"); return 0; }
    fprintf(stderr, "no case %s\n", argv[3]); return 2;
}
