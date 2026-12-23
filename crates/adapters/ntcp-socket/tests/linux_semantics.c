// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
// Blocking and readiness semantics, one case per run. The same binary runs on the
// kernel's TCP and on ntcp, so every CHECK is one that Linux itself passes.
// The peer is linux_semantics.py: it takes the orders that tell() prints.
#include "common.h"
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <sys/resource.h>
#include <sys/select.h>

enum { PEER_PORT = 16410, LISTEN_PORT = 16411 };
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
    pthread_attr_t attr; CHECK(!pthread_attr_init(&attr) && !pthread_attr_setstacksize(&attr, 128 << 10));
    CHECK(!pthread_create(&a->thread, &attr, aside_main, a) && !pthread_attr_destroy(&attr));
}
static long aside_join(struct aside *a, int ms) {
    struct timespec until; CHECK(!clock_gettime(CLOCK_REALTIME, &until));
    until.tv_sec += ms / 1000; until.tv_nsec += ms % 1000 * 1000000L;
    if (until.tv_nsec >= 1000000000L) { until.tv_nsec -= 1000000000L; ++until.tv_sec; }
    if (pthread_timedjoin_np(a->thread, NULL, &until)) { fprintf(stderr, "%s: still blocked after %d ms\n", a->what, ms); abort(); }
    errno = a->error; return a->result;
}

static atomic_int handled; static _Atomic double handled_at;
static void on_signal(int sig) { (void)sig; atomic_store(&handled_at, now_sec()); atomic_fetch_add(&handled, 1); }
static void handle(int sig, int flags) {
    struct sigaction act = {.sa_handler = on_signal, .sa_flags = flags}; CHECK(!sigemptyset(&act.sa_mask) && !sigaction(sig, &act, NULL));
}
static sigset_t set_of(int sig) { sigset_t set; CHECK(!sigemptyset(&set)); if (sig) CHECK(!sigaddset(&set, sig)); return set; }

// Sends sig to the thread that starts it: after ms, and then every 200 ms until the call is over.
struct kicker { pthread_t target, thread; int sig, us; atomic_int over, sent; };
static void *kicker_main(void *p) {
    struct kicker *k = p; usleep((useconds_t)k->us);
    while (!atomic_load(&k->over)) {
        CHECK(!pthread_kill(k->target, k->sig)); atomic_fetch_add(&k->sent, 1);
        for (int i = 0; i < 200 && !atomic_load(&k->over); ++i) usleep(1000);
    }
    return NULL;
}
static void kick_after(struct kicker *k, int sig, int us) {
    k->target = pthread_self(); k->sig = sig; k->us = us; atomic_store(&k->over, 0); atomic_store(&k->sent, 0);
    CHECK(!pthread_create(&k->thread, NULL, kicker_main, k));
}
static int kick_over(struct kicker *k) { atomic_store(&k->over, 1); CHECK(!pthread_join(k->thread, NULL)); return atomic_load(&k->sent); }

// Every call that waits for readiness, behind one signature: fd is the socket, ep an epoll with it.
static struct timespec *ms_spec(struct timespec *t, int ms) { *t = (struct timespec){ms / 1000, ms % 1000 * 1000000L}; return ms < 0 ? NULL : t; }
static int wait_poll(int fd, int ep, int ms, const sigset_t *mask) { (void)ep; (void)mask; struct pollfd p = {.fd = fd, .events = POLLIN}; return poll(&p, 1, ms); }
static int wait_select(int fd, int ep, int ms, const sigset_t *mask) {
    (void)ep; (void)mask; fd_set set; FD_ZERO(&set); FD_SET(fd, &set); struct timeval t = {ms / 1000, ms % 1000 * 1000};
    return select(fd + 1, &set, NULL, NULL, ms < 0 ? NULL : &t);
}
static int wait_epoll(int fd, int ep, int ms, const sigset_t *mask) { (void)fd; (void)mask; struct epoll_event e; return epoll_wait(ep, &e, 1, ms); }
static int wait_ppoll(int fd, int ep, int ms, const sigset_t *mask) { (void)ep; struct pollfd p = {.fd = fd, .events = POLLIN}; struct timespec t; return ppoll(&p, 1, ms_spec(&t, ms), mask); }
static int wait_pselect(int fd, int ep, int ms, const sigset_t *mask) {
    (void)ep; fd_set set; FD_ZERO(&set); FD_SET(fd, &set); struct timespec t; return pselect(fd + 1, &set, NULL, NULL, ms_spec(&t, ms), mask);
}
static int wait_epoll_pwait(int fd, int ep, int ms, const sigset_t *mask) { (void)fd; struct epoll_event e; return epoll_pwait(ep, &e, 1, ms, mask); }
static int wait_epoll_pwait2(int fd, int ep, int ms, const sigset_t *mask) { (void)fd; struct epoll_event e; struct timespec t; return epoll_pwait2(ep, &e, 1, ms_spec(&t, ms), mask); }
static const struct { const char *name; int masked; int (*call)(int, int, int, const sigset_t *); } WAITS[] = {
    {"poll", 0, wait_poll}, {"select", 0, wait_select}, {"epoll_wait", 0, wait_epoll}, {"ppoll", 1, wait_ppoll},
    {"pselect", 1, wait_pselect}, {"epoll_pwait", 1, wait_epoll_pwait}, {"epoll_pwait2", 1, wait_epoll_pwait2},
};
enum { NWAITS = sizeof(WAITS) / sizeof(WAITS[0]) };
#define WAIT_CHECK(w, expr) do { if (!(expr)) { fprintf(stderr, "in %s: ", WAITS[w].name); CHECK(expr); } } while (0)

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

// epoll_ctl takes any event bit, as poll does, and reports those that hold.
static void event_bits(void) {
    int fd = connect4(peer_ip, PEER_PORT, 0), ep = epoll_create1(0); struct epoll_event e; CHECK(ep >= 0);
    uint32_t odd = EPOLLPRI | EPOLLRDBAND | EPOLLWRBAND | EPOLLMSG;
    epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN | odd, 1); CHECK(!epoll_wait(ep, &e, 1, 50));
    epoll_ctl_u64(ep, EPOLL_CTL_MOD, fd, EPOLLOUT | odd, 2);
    CHECK(epoll_wait(ep, &e, 1, 1000) == 1 && e.data.u64 == 2 && (e.events & ~(uint32_t)EPOLLWRBAND) == EPOLLOUT);
    epoll_ctl_u64(ep, EPOLL_CTL_MOD, fd, EPOLLRDNORM | EPOLLET, 3); CHECK(!epoll_wait(ep, &e, 1, 50));
    tell("send 0 1 50"); CHECK(epoll_wait(ep, &e, 1, 2000) == 1 && e.data.u64 == 3 && e.events == EPOLLRDNORM && !epoll_wait(ep, &e, 1, 50));
    epoll_ctl_u64(ep, EPOLL_CTL_MOD, fd, EPOLLIN | EPOLLRDNORM | EPOLLPRI | EPOLLWRNORM, 4);
    CHECK(epoll_wait(ep, &e, 1, 1000) == 1 && e.events == (EPOLLIN | EPOLLRDNORM | EPOLLWRNORM));
    epoll_ctl_u64(ep, EPOLL_CTL_DEL, fd, 0, 0);
    e.events = EPOLLIN | EPOLLPRI | EPOLLEXCLUSIVE; CHECK_ERRNO(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e), EINVAL);
    struct pollfd p = {.fd = fd, .events = POLLIN | POLLPRI | POLLRDBAND | POLLMSG}; CHECK(poll(&p, 1, 1000) == 1 && p.revents == POLLIN);
    CHECK(!close(ep) && !close(fd));
}

static void waits_with_masks(void) {
    int fd = connect4(peer_ip, PEER_PORT, 0), ep = epoll_create1(0); CHECK(ep >= 0); epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
    handle(SIGUSR1, SA_RESTART); handle(SIGUSR2, SA_RESTART);
    sigset_t none = set_of(0), usr1 = set_of(SIGUSR1), usr2 = set_of(SIGUSR2), now; struct kicker k; double start;
    CHECK(!pthread_sigmask(SIG_SETMASK, &usr1, NULL));
#define MASK_IS_USR1() (!pthread_sigmask(SIG_SETMASK, NULL, &now) && sigismember(&now, SIGUSR1) == 1 && sigismember(&now, SIGUSR2) == 0)
    for (int w = 0; w < NWAITS; ++w) {
        int (*call)(int, int, int, const sigset_t *) = WAITS[w].call;
        start = now_sec(); WAIT_CHECK(w, !call(fd, ep, 0, NULL) && !call(fd, ep, 60, NULL) && now_sec() - start >= .059);
        if (!WAITS[w].masked) continue;
        // Pending before the call: only the mask of the call lets it in, and it ends the wait.
        atomic_store(&handled, 0); CHECK(!raise(SIGUSR1) && !atomic_load(&handled));
        errno = 0; WAIT_CHECK(w, call(fd, ep, 5000, &none) == -1 && errno == EINTR && atomic_load(&handled) == 1 && MASK_IS_USR1());
        // Blocked by the mask of the call alone: the handler runs when the call is over, not in the middle.
        atomic_store(&handled, 0); kick_after(&k, SIGUSR2, 60000); start = now_sec();
        WAIT_CHECK(w, call(fd, ep, 400, &usr2) == 0); double end = now_sec(); kick_over(&k);
        WAIT_CHECK(w, end - start >= .39 && atomic_load(&handled) >= 1 && atomic_load(&handled_at) - start >= .39 && MASK_IS_USR1());
        // At any moment around the call: never lost, never early.
        for (int i = 0; i < 150; ++i) {
            atomic_store(&handled, 0); kick_after(&k, SIGUSR1, i * 37 % 4000);
            errno = 0; WAIT_CHECK(w, call(fd, ep, 20000, &none) == -1 && errno == EINTR && atomic_load(&handled) == 1);
            WAIT_CHECK(w, kick_over(&k) == 1);
        }
    }
    tell("send 0 1 0"); struct pollfd p = {.fd = fd, .events = POLLIN}; CHECK(poll(&p, 1, 2000) == 1);
    // Readiness goes before a pending signal, which then stays pending.
    atomic_store(&handled, 0); CHECK(!raise(SIGUSR1));
    for (int w = 0; w < NWAITS; ++w) WAIT_CHECK(w, WAITS[w].call(fd, ep, 5000, &none) == 1 && !atomic_load(&handled) && MASK_IS_USR1());
    struct timespec zero = {0}; CHECK(sigtimedwait(&usr1, NULL, &zero) == SIGUSR1 && !close(ep) && !close(fd));
#undef MASK_IS_USR1
}

// A handler ends every wait for readiness, SA_RESTART or not, whenever it runs.
static void signal_ends_waits(void) {
    int fd = connect4(peer_ip, PEER_PORT, 0), ep = epoll_create1(0); CHECK(ep >= 0); epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
    for (int w = 0; w < NWAITS; ++w) {
        int late = 0;
        for (int i = 0; i < 200; ++i) {
            struct kicker k; handle(SIGUSR1, i & 1 ? SA_RESTART : 0); kick_after(&k, SIGUSR1, 3000 + i * 37 % 3000);
            errno = 0; WAIT_CHECK(w, WAITS[w].call(fd, ep, i & 2 ? -1 : 20000, NULL) == -1 && errno == EINTR);
            late += kick_over(&k) > 1;  // The first one came before the call, or it was lost.
        }
        if (late > 4) { fprintf(stderr, "%s: %d of 200 signals did not end the wait\n", WAITS[w].name, late); abort(); }
    }
    CHECK(!close(ep) && !close(fd));
}

static void backlog_is(int fd, int queued, int backlog) {
    struct tcp_info info; socklen_t len = sizeof(info); CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len));
    if ((int)info.tcpi_unacked != queued || (int)info.tcpi_sacked != backlog) {
        fprintf(stderr, "queue %u of %u, expected %d of %d\n", info.tcpi_unacked, info.tcpi_sacked, queued, backlog); abort();
    }
}
// listen() again changes the backlog and nothing else.
static void listen_again(void) {
    int fd = listen4(local_ip, LISTEN_PORT, 4, 1), kids[6]; backlog_is(fd, 0, 4);
    for (int i = 0; i < 3; ++i) tell("dial %d 0", LISTEN_PORT);
    usleep(500000); backlog_is(fd, 3, 4);
    CHECK(!listen(fd, 4)); backlog_is(fd, 3, 4); CHECK(!listen(fd, 1)); backlog_is(fd, 3, 1);
    CHECK(get_opt_int(fd, SOL_SOCKET, SO_ACCEPTCONN) == 1);
    for (int i = 0; i < 3; ++i) CHECK((kids[i] = accept(fd, NULL, NULL)) >= 0);
    CHECK(!listen(fd, 7)); backlog_is(fd, 0, 7);
    for (int i = 0; i < 3; ++i) tell("dial %d 0", LISTEN_PORT);
    for (int i = 3; i < 6; ++i) CHECK((kids[i] = accept(fd, NULL, NULL)) >= 0);
    for (int i = 0; i < 6; ++i) CHECK(send(kids[i], "x", 1, MSG_NOSIGNAL) == 1 && !close(kids[i]));
    CHECK(!close(fd));
    fd = connect4(peer_ip, PEER_PORT, 0); CHECK_ERRNO(listen(fd, 1), EINVAL); CHECK(!close(fd));
}

static long accept_one(void *fd) { return accept(*(int *)fd, NULL, NULL); }
// Any number of threads may wait. They keep nobody else out, and each wakes for its own event.
static void many_waiters(void) {
    enum { READERS = 900, ACCEPTORS = 300 };
    static struct aside readers[READERS], acceptors[ACCEPTORS]; static int fds[READERS];
    struct rlimit files; CHECK(!getrlimit(RLIMIT_NOFILE, &files)); files.rlim_cur = files.rlim_max; CHECK(!setrlimit(RLIMIT_NOFILE, &files));
    int listener = listen4(local_ip, LISTEN_PORT, 128, 1);
    for (int i = 0; i < READERS; ++i) { fds[i] = connect4(peer_ip, PEER_PORT, 0); aside_start(&readers[i], "a reader", recv_one, &fds[i]); }
    for (int i = 0; i < ACCEPTORS; ++i) aside_start(&acceptors[i], "an acceptor", accept_one, &listener);
    usleep(1000000);
    for (int i = 0; i < READERS; ++i) if (atomic_load(&readers[i].done)) { fprintf(stderr, "reader %d got %ld, errno %d\n", i, readers[i].result, readers[i].error); abort(); }
    for (int i = 0; i < ACCEPTORS; ++i) if (atomic_load(&acceptors[i].done)) { fprintf(stderr, "acceptor %d got %ld, errno %d\n", i, acceptors[i].result, acceptors[i].error); abort(); }

    int fd = connect4(peer_ip, PEER_PORT, 0); char byte; CHECK_ERRNO(recv(fd, &byte, 1, MSG_DONTWAIT), EAGAIN);
    tell("send %d 1 20", READERS); CHECK(recv(fd, &byte, 1, 0) == 1 && !close(fd));
    double slowest = 0;
    for (int i = 0; i < 40; ++i) {
        int reader = (i * 577 + 331) % READERS; double start = now_sec();
        tell("send %d 1 0", reader); CHECK(aside_join(&readers[reader], 2000) == 1);
        if (now_sec() - start > slowest) slowest = now_sec() - start;
        CHECK(!close(fds[reader])); fds[reader] = -1;
    }
    fprintf(stderr, "slowest of 40 single wake-ups: %.1f ms\n", slowest * 1e3);
    for (int i = 0; i < ACCEPTORS; ++i) tell("dial %d %d", LISTEN_PORT, i);
    for (int i = 0; i < ACCEPTORS; ++i) { long child = aside_join(&acceptors[i], 10000); CHECK(child >= 0 && !close((int)child)); }
    for (int i = 0; i < READERS; ++i) if (fds[i] >= 0) tell("send %d 1 0", i);
    for (int i = 0; i < READERS; ++i) if (fds[i] >= 0) CHECK(aside_join(&readers[i], 10000) == 1 && !close(fds[i]));
    CHECK(!close(listener));
}

static const struct { const char *name; void (*run)(void); } CASES[] = {
    {"errqueue_beside_reader", errqueue_beside_reader},
    {"event_bits", event_bits},
    {"waits_with_masks", waits_with_masks},
    {"signal_ends_waits", signal_ends_waits},
    {"listen_again", listen_again},
    {"many_waiters", many_waiters},
};

int main(int argc, char **argv) {
    CHECK(argc == 4); peer_ip = argv[1]; local_ip = argv[2]; alarm(60);
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); ++i)
        if (!strcmp(CASES[i].name, argv[3])) { CASES[i].run(); tell("done"); return 0; }
    fprintf(stderr, "no case %s\n", argv[3]); return 2;
}
