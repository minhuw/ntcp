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
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/uio.h>
#include <sys/wait.h>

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

// A reset after the peer's FIN takes nothing from a reader, who gets the data and then the end. A writer gets EPIPE.
static void reset_after_the_end(void) {
    for (int write_first = 0; write_first < 2; ++write_first) {
        int fd = connect4(peer_ip, PEER_PORT, 0); char data[2000]; tell("leave %d 1000 100", write_first);
        struct pollfd p = {.fd = fd}; CHECK(poll(&p, 1, 5000) == 1 && p.revents == (POLLERR | POLLHUP));
        if (write_first) CHECK_ERRNO(send(fd, "x", 1, MSG_NOSIGNAL), EPIPE);
        CHECK(recv(fd, data, sizeof(data), 0) == 1000);
        for (int i = 0; i < 3; ++i) CHECK(recv(fd, data, sizeof(data), 0) == 0);
        CHECK(get_opt_int(fd, SOL_SOCKET, SO_ERROR) == (write_first ? 0 : EPIPE));
        CHECK_ERRNO(send(fd, "x", 1, MSG_NOSIGNAL), EPIPE); CHECK(!close(fd));
    }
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
// Waits until `queued` connections have arrived, however long the machine takes for them.
static void backlog_fills(int fd, int queued, int backlog) {
    struct tcp_info info; socklen_t len = sizeof(info); double start = now_sec();
    do { CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len)); usleep(1000); } while ((int)info.tcpi_unacked < queued && now_sec() - start < 10);
    if (now_sec() - start > .5) fprintf(stderr, "slowest arrival of %d connections: %.0f ms\n", queued, (now_sec() - start) * 1e3);
    backlog_is(fd, queued, backlog);
}
// listen() again changes the backlog and nothing else.
static void listen_again(void) {
    int fd = listen4(local_ip, LISTEN_PORT, 4, 1), kids[6]; backlog_is(fd, 0, 4);
    for (int i = 0; i < 3; ++i) tell("dial %d 0", LISTEN_PORT);
    backlog_fills(fd, 3, 4);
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

// A wait on an epoll by one of WAITS, or on the epoll as a descriptor.
struct ep_wait { int ep, ms, how; struct epoll_event event; double end; };
static long ep_wait(void *p) {
    struct ep_wait *w = p; struct timespec t; long n;
    if (w->how == 0) n = epoll_wait(w->ep, &w->event, 1, w->ms);
    else if (w->how == 1) n = epoll_pwait(w->ep, &w->event, 1, w->ms, NULL);
    else if (w->how == 2) n = epoll_pwait2(w->ep, &w->event, 1, ms_spec(&t, w->ms), NULL);
    else n = WAITS[w->how - 3].call(w->ep, w->ep, w->ms, NULL);  // poll and select
    w->end = now_sec(); return n;
}
static const char *const EP_WAITS[] = {"epoll_wait", "epoll_pwait", "epoll_pwait2", "poll on the epoll", "select on the epoll"};
enum { EVENT_WAITS = 3, EP_WAIT_KINDS = 5 };
static int is_readable(int fd) { struct pollfd p = {.fd = fd, .events = POLLIN}; int n = poll(&p, 1, 0); CHECK(n >= 0 && p.revents == (n ? POLLIN : 0)); return n; }
static void read_one(int fd) { char byte; CHECK(recv(fd, &byte, 1, 0) == 1); }

// A thread that already waits on an epoll sees the sockets that join later.
static void epoll_joined_while_waiting(void) {
    int conns = 0;
    for (int how = 0; how < EP_WAIT_KINDS; ++how) {
        int ep = epoll_create1(0); CHECK(ep >= 0); struct aside waiter; struct ep_wait w = {.ep = ep, .ms = -1, .how = how};
        aside_start(&waiter, EP_WAITS[how], ep_wait, &w); usleep(50000);
        int quiet = connect4(peer_ip, PEER_PORT, 0), fd = connect4(peer_ip, PEER_PORT, 0);
        epoll_ctl_u64(ep, EPOLL_CTL_ADD, quiet, EPOLLIN, 1); epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN, 2);
        usleep(100000);
        CHECK(!atomic_load(&waiter.done));
        tell("send %d 1 0", conns + 1); CHECK(aside_join(&waiter, 2000) == 1);
        if (how < EVENT_WAITS) CHECK(w.event.data.u64 == 2 && w.event.events == EPOLLIN);
        // One that is ready when it joins, and a timeout that spans the change.
        CHECK(!close(ep)); ep = epoll_create1(0); CHECK(ep >= 0);
        w = (struct ep_wait){.ep = ep, .ms = 20000, .how = how};
        aside_start(&waiter, EP_WAITS[how], ep_wait, &w); usleep(50000);
        CHECK(is_readable(fd)); epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN, 3); CHECK(aside_join(&waiter, 2000) == 1);
        if (how < EVENT_WAITS) CHECK(w.event.data.u64 == 3);
        CHECK(!close(ep)); ep = epoll_create1(0); CHECK(ep >= 0);
        w = (struct ep_wait){.ep = ep, .ms = 300, .how = how}; double start = now_sec();
        aside_start(&waiter, EP_WAITS[how], ep_wait, &w); usleep(50000);
        epoll_ctl_u64(ep, EPOLL_CTL_ADD, quiet, EPOLLIN, 4);
        CHECK(aside_join(&waiter, 5000) == 0 && w.end - start >= .299 && w.end - start < 2);
        CHECK(!close(ep) && !close(fd) && !close(quiet)); conns += 2;
    }
}

// An epoll is readable while an event waits in it, for poll and select and in another epoll.
static void epoll_as_descriptor(void) {
    for (int order = 0; order < 2; ++order) {  // The inner epoll joins the outer one before and after its first socket.
        int fd = connect4(peer_ip, PEER_PORT, 0), inner = epoll_create1(0), outer = epoll_create1(0); struct epoll_event e;
        CHECK(inner >= 0 && outer >= 0);
        if (order) epoll_ctl_u64(inner, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        epoll_ctl_u64(outer, EPOLL_CTL_ADD, inner, EPOLLIN, 9);
        if (!order) epoll_ctl_u64(inner, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        for (int round = 0; round < 3; ++round) {
            for (int w = 0; w < NWAITS; ++w) WAIT_CHECK(w, !WAITS[w].call(inner, outer, 0, NULL) && !WAITS[w].call(inner, outer, 20, NULL));
            for (int w = 0; w < NWAITS; ++w) {
                tell("send %d 1 20", order); WAIT_CHECK(w, WAITS[w].call(inner, outer, w & 1 ? -1 : 5000, NULL) == 1);
                CHECK(is_readable(inner) && epoll_wait(outer, &e, 1, 0) == 1 && e.data.u64 == 9 && e.events == EPOLLIN);
                CHECK(epoll_wait(inner, &e, 1, -1) == 1 && e.data.u64 == 1 && is_readable(inner));  // Level-triggered: still there.
                read_one(fd); CHECK(!is_readable(inner) && !epoll_wait(outer, &e, 1, 0) && !epoll_wait(inner, &e, 1, 0));
            }
            // Edge-triggered: readable until the event is taken, not until the data is.
            epoll_ctl_u64(inner, EPOLL_CTL_MOD, fd, EPOLLIN | EPOLLET, 2); CHECK(!is_readable(inner));
            tell("send %d 1 0", order); CHECK(epoll_wait(outer, &e, 1, 2000) == 1 && is_readable(inner));
            CHECK(epoll_wait(inner, &e, 1, 0) == 1 && e.data.u64 == 2 && !is_readable(inner) && !epoll_wait(outer, &e, 1, 0));
            // Armed again it is there at once, and gone with the registration.
            epoll_ctl_u64(inner, EPOLL_CTL_MOD, fd, EPOLLIN, 3); CHECK(is_readable(inner) && epoll_wait(outer, &e, 1, 0) == 1);
            epoll_ctl_u64(inner, EPOLL_CTL_DEL, fd, 0, 0); CHECK(!is_readable(inner) && !epoll_wait(outer, &e, 1, 0));
            read_one(fd); epoll_ctl_u64(inner, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        }
        tell("send %d 1 0", order); CHECK(epoll_wait(outer, &e, 1, 2000) == 1 && !close(fd));
        CHECK(!is_readable(inner) && !epoll_wait(outer, &e, 1, 0) && !close(inner) && !close(outer));
    }
}

// New data is a new edge for an outer epoll that holds the inner one edge-triggered, also while older data waits.
static void epoll_edges_in_epoll(void) {
    for (int order = 0; order < 2; ++order) {  // The inner epoll joins the outer one before and after its first socket.
        int fd = connect4(peer_ip, PEER_PORT, 0), inner = epoll_create1(0), outer = epoll_create1(0); struct epoll_event e;
        CHECK(inner >= 0 && outer >= 0);
        if (order) epoll_ctl_u64(inner, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        epoll_ctl_u64(outer, EPOLL_CTL_ADD, inner, EPOLLIN | EPOLLET, 9);
        if (!order) epoll_ctl_u64(inner, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        for (int round = 0; round < 5; ++round) {
            tell("send %d 1 20", order); CHECK(epoll_wait(outer, &e, 1, 2000) == 1 && e.data.u64 == 9 && !epoll_wait(outer, &e, 1, 20));
        }
        for (int round = 0; round < 5; ++round) { CHECK(epoll_wait(inner, &e, 1, 0) == 1 && e.data.u64 == 1); read_one(fd); }
        CHECK(!epoll_wait(inner, &e, 1, 0) && !close(fd) && !close(inner) && !close(outer));
    }
}

// Every descriptor of an epoll names the same one: event loops register through a dup.
static void epoll_dup(void) {
    for (int order = 0; order < 2; ++order) {
        int fd = connect4(peer_ip, PEER_PORT, 0), ep = epoll_create1(0); struct epoll_event e; CHECK(ep >= 0);
        if (order) epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        int name = fcntl(ep, F_DUPFD_CLOEXEC, 3), third = dup(ep); CHECK(name >= 0 && third >= 0 && dup2(ep, third) == third);
        if (!order) epoll_ctl_u64(name, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        e = (struct epoll_event){.events = EPOLLIN}; CHECK_ERRNO(epoll_ctl(order ? third : ep, EPOLL_CTL_ADD, fd, &e), EEXIST);
        struct aside waiter; struct ep_wait w = {.ep = ep, .ms = -1};
        aside_start(&waiter, "epoll_wait beside a dup", ep_wait, &w); usleep(50000); CHECK(!atomic_load(&waiter.done));
        tell("send %d 1 0", order); CHECK(aside_join(&waiter, 2000) == 1 && w.event.data.u64 == 1);
        CHECK(is_readable(name) && epoll_wait(third, &e, 1, 0) == 1);
        epoll_ctl_u64(third, EPOLL_CTL_MOD, fd, EPOLLIN, 5); CHECK(epoll_wait(ep, &e, 1, 1000) == 1 && e.data.u64 == 5);
        CHECK(!close(ep)); CHECK_ERRNO(epoll_wait(ep, &e, 1, 0), EBADF);
        CHECK(epoll_wait(name, &e, 1, 1000) == 1 && e.data.u64 == 5); read_one(fd); CHECK(!epoll_wait(name, &e, 1, 0));
        tell("send %d 1 20", order); CHECK(epoll_wait(third, &e, 1, 2000) == 1 && !close(name) && !close(third) && !close(fd));
    }
}

// A vfork child has descriptors of its own but shares our memory. An epoll that it closes stays open here.
static void epoll_closed_by_vfork_child(void) {
    int fd = connect4(peer_ip, PEER_PORT, 0), ep = epoll_create1(0), status; struct epoll_event e; CHECK(ep >= 0);
    pid_t child = vfork(); if (!child) _exit(close(ep));
    CHECK(child > 0 && waitpid(child, &status, 0) == child && status == 0);
    int name = dup(ep); CHECK(name >= 0); epoll_ctl_u64(name, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
    tell("send 0 1 20"); CHECK(epoll_wait(ep, &e, 1, 2000) == 1 && e.data.u64 == 1 && !close(name) && !close(ep) && !close(fd));
}

static long thread_sleeps(void) { struct rusage u; CHECK(!getrusage(RUSAGE_THREAD, &u)); return u.ru_nvcsw; }
// An idle waiter sleeps until an event comes. It does not look every few milliseconds.
static void epoll_sleeps_until_the_event(void) {
    enum { ROUNDS = 8 }; int ep = epoll_create1(0); double worst = 0; long most = 0; CHECK(ep >= 0);
    for (int i = 0; i < ROUNDS; ++i) {
        int fd = connect4(peer_ip, PEER_PORT, 0); struct epoll_event e; epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, EPOLLIN, 1);
        CHECK(!epoll_wait(ep, &e, 1, 0)); long before = thread_sleeps(); double start = now_sec();
        CHECK(!epoll_wait(ep, &e, 1, 300)); long idle = thread_sleeps() - before; CHECK(now_sec() - start >= .299);
        tell("send %d 1 300", i); before = thread_sleeps(); start = now_sec();
        CHECK(epoll_wait(ep, &e, 1, i & 1 ? -1 : 20000) == 1); double took = now_sec() - start; idle += thread_sleeps() - before;
        if (took > worst) worst = took;
        if (idle > most) most = idle;
        CHECK(!close(fd));
    }
    fprintf(stderr, "slowest event, sent after 300 ms: %.0f ms; at most %ld sleeps in both waits\n", worst * 1e3, most);
    CHECK(most <= 16 && !close(ep));
}

// Several threads share an epoll. Whatever they are doing when an event comes, one of them takes it.
static int shared_ep, shared_fds[8]; static uint32_t shared_events; static atomic_int shared_seen[8];
static long shared_worker(void *unused) {
    (void)unused; struct epoll_event e[2];
    for (;;) {
        int n = epoll_wait(shared_ep, e, 2, -1); CHECK(n > 0);
        for (int i = 0; i < n; ++i) {
            if (e[i].data.u64 == 99) return 0;  // Level-triggered, for every worker.
            int fd = shared_fds[e[i].data.u64]; char bytes[16]; ssize_t got;
            while ((got = recv(fd, bytes, sizeof(bytes), MSG_DONTWAIT)) > 0) atomic_fetch_add(&shared_seen[e[i].data.u64], (int)got);
            CHECK(got == -1 && errno == EAGAIN);
            if (shared_events & EPOLLONESHOT) epoll_ctl_u64(shared_ep, EPOLL_CTL_MOD, fd, shared_events, e[i].data.u64);
        }
    }
}
static void epoll_shared_by_threads(void) {
    static const uint32_t KINDS[] = {EPOLLIN, EPOLLIN | EPOLLET, EPOLLIN | EPOLLONESHOT}; enum { WORKERS = 6, FDS = 8, ROUNDS = 150 };
    for (int kind = 0; kind < 3; ++kind) {
        shared_ep = epoll_create1(0); CHECK(shared_ep >= 0); shared_events = KINDS[kind]; struct aside workers[WORKERS];
        for (int i = 0; i < WORKERS; ++i) aside_start(&workers[i], "a worker", shared_worker, NULL);
        for (int i = 0; i < FDS; ++i) {
            atomic_store(&shared_seen[i], 0); shared_fds[i] = connect4(peer_ip, PEER_PORT, 0);
            epoll_ctl_u64(shared_ep, EPOLL_CTL_ADD, shared_fds[i], shared_events, (uint64_t)i);
        }
        for (int round = 1; round <= ROUNDS; ++round) {
            int first = round % FDS, burst = 1 + round % 3;
            for (int i = 0; i < burst; ++i) tell("send %d 1 0", kind * FDS + (first + i) % FDS);
            double start = now_sec(); int want = 0, seen; for (int r = 1; r <= round; ++r) want += 1 + r % 3;
            do { seen = 0; for (int i = 0; i < FDS; ++i) seen += atomic_load(&shared_seen[i]); usleep(200); } while (seen < want && now_sec() - start < 3);
            if (seen != want) { fprintf(stderr, "kind %d, round %d: %d of %d bytes seen, an event is lost\n", kind, round, seen, want); abort(); }
        }
        int over = eventfd(1, 0); CHECK(over >= 0); epoll_ctl_u64(shared_ep, EPOLL_CTL_ADD, over, EPOLLIN, 99);
        for (int i = 0; i < WORKERS; ++i) aside_join(&workers[i], 3000);
        for (int i = 0; i < FDS; ++i) CHECK(!close(shared_fds[i]));
        CHECK(!close(over) && !close(shared_ep));
    }
}

// A ready socket joins at any moment around the start of the wait.
static void epoll_join_race(void) {
    int fd = connect4(peer_ip, PEER_PORT, 0); tell("send 0 1 0"); struct pollfd p = {.fd = fd, .events = POLLIN}; CHECK(poll(&p, 1, 2000) == 1);
    for (int i = 0; i < 600; ++i) {
        int ep = epoll_create1(0); CHECK(ep >= 0); struct aside waiter; struct ep_wait w = {.ep = ep, .ms = -1, .how = i % EP_WAIT_KINDS};
        aside_start(&waiter, EP_WAITS[w.how], ep_wait, &w); usleep((useconds_t)(i * 37 % 300));
        epoll_ctl_u64(ep, EPOLL_CTL_ADD, fd, i & 1 ? EPOLLIN | EPOLLET : EPOLLIN, 7);
        CHECK(aside_join(&waiter, 3000) == 1 && !close(ep));
    }
    CHECK(!close(fd));
}

// Every blocking call, for one octet. The buffers are not on the stack, so a late write would be seen.
static char one_byte[1];
static struct iovec one_vec = {one_byte, 1};
static long c_read(int fd) { return read(fd, one_byte, 1); }
static long c_readv(int fd) { return readv(fd, &one_vec, 1); }
static long c_recv(int fd) { return recv(fd, one_byte, 1, 0); }
static long c_recvfrom(int fd) { return recvfrom(fd, one_byte, 1, 0, NULL, NULL); }
static long c_recvmsg(int fd) { struct msghdr m = {.msg_iov = &one_vec, .msg_iovlen = 1}; return recvmsg(fd, &m, 0); }
static long c_accept(int fd) { return accept(fd, NULL, NULL); }
static long c_accept4(int fd) { return accept4(fd, NULL, NULL, SOCK_CLOEXEC); }
static long c_write(int fd) { return write(fd, one_byte, 1); }
static long c_writev(int fd) { return writev(fd, &one_vec, 1); }
static long c_send(int fd) { return send(fd, one_byte, 1, 0); }
static long c_sendto(int fd) { return sendto(fd, one_byte, 1, 0, NULL, 0); }
static long c_sendmsg(int fd) { struct msghdr m = {.msg_iov = &one_vec, .msg_iovlen = 1}; return sendmsg(fd, &m, 0); }
enum side { INPUT, ACCEPT, OUTPUT };
static const struct { const char *name; enum side side; long (*call)(int); } CALLS[] = {
    {"read", INPUT, c_read}, {"readv", INPUT, c_readv}, {"recv", INPUT, c_recv}, {"recvfrom", INPUT, c_recvfrom}, {"recvmsg", INPUT, c_recvmsg},
    {"accept", ACCEPT, c_accept}, {"accept4", ACCEPT, c_accept4},
    {"write", OUTPUT, c_write}, {"writev", OUTPUT, c_writev}, {"send", OUTPUT, c_send}, {"sendto", OUTPUT, c_sendto}, {"sendmsg", OUTPUT, c_sendmsg},
};
#define CALL_CHECK(what, expr) do { if (!(expr)) { fprintf(stderr, "in %s: ", what); CHECK(expr); } } while (0)

static void fill(int fd) {  // Until the socket takes nothing more, also not after a window probe that carries data.
    static const char block[1 << 16]; int idle = 0;
    while (idle < 200) { ssize_t n = send(fd, block, sizeof(block), MSG_DONTWAIT); if (n > 0) idle = 0; else { CHECK(errno == EAGAIN); ++idle; usleep(5000); } }
}
static void set_timeout(int fd, int option, int ms) { struct timeval t = {ms / 1000, ms % 1000 * 1000}; CHECK(!setsockopt(fd, SOL_SOCKET, option, &t, sizeof(t))); }

// signal(7): a handler ends a blocked call with EINTR. With SA_RESTART the call goes on, but not if the socket has a timeout.
static void signal_ends_calls(void) {
    int listener = listen4(local_ip, LISTEN_PORT, 8, 1), conns = 0;
    for (size_t c = 0; c < sizeof(CALLS) / sizeof(CALLS[0]); ++c) {
        const char *name = CALLS[c].name; enum side side = CALLS[c].side; struct kicker k; double start;
        int fd = side == ACCEPT ? listener : connect4(peer_ip, PEER_PORT, 0), option = side == OUTPUT ? SO_SNDTIMEO : SO_RCVTIMEO;
        if (side == OUTPUT) fill(fd);
        for (int timeout = 0; timeout < 2; ++timeout) for (int restart = 0; restart < 2; ++restart) {
            if (restart && !timeout) continue;
            handle(SIGUSR1, restart ? SA_RESTART : 0); set_timeout(fd, option, timeout ? 5000 : 0);
            atomic_store(&handled, 0); kick_after(&k, SIGUSR1, 40000); start = now_sec();
            errno = 0; CALL_CHECK(name, CALLS[c].call(fd) == -1 && errno == EINTR && now_sec() - start >= .039);
            CALL_CHECK(name, kick_over(&k) == 1 && atomic_load(&handled) == 1);
        }
        set_timeout(fd, option, 100); start = now_sec();
        errno = 0; CALL_CHECK(name, CALLS[c].call(fd) == -1 && errno == EAGAIN && now_sec() - start >= .099);
        // With SA_RESTART the call outlives any number of handlers and then does its work.
        handle(SIGUSR1, SA_RESTART); set_timeout(fd, option, 0); atomic_store(&handled, 0); start = now_sec();
        if (side == INPUT) tell("send %d 1 500", conns); else if (side == ACCEPT) tell("dial %d 500", LISTEN_PORT); else tell("drain %d 500", conns);
        kick_after(&k, SIGUSR1, 40000); long result = CALLS[c].call(fd); double took = now_sec() - start; kick_over(&k);
        if (took < .5) fprintf(stderr, "%s took %.0f ms, expected 500\n", name, took * 1e3);
        CALL_CHECK(name, (side == ACCEPT ? result >= 0 && !close((int)result) : result == 1) && took >= .5 && atomic_load(&handled) >= 1);
        if (side != ACCEPT) { CHECK(!close(fd)); ++conns; }
    }
    // The same for a reader that stands behind another one.
    int fd = connect4(peer_ip, PEER_PORT, 0); struct aside first; struct kicker k;
    aside_start(&first, "the first reader", recv_one, &fd); usleep(50000);
    handle(SIGUSR1, 0); kick_after(&k, SIGUSR1, 40000); CHECK_ERRNO(recv(fd, one_byte, 1, 0), EINTR); CHECK(kick_over(&k) == 1);
    handle(SIGUSR1, SA_RESTART); tell("send %d 1 300", conns); tell("send %d 1 600", conns); kick_after(&k, SIGUSR1, 40000);
    CHECK(recv(fd, one_byte, 1, 0) == 1); kick_over(&k); CHECK(aside_join(&first, 5000) == 1 && !close(fd) && !close(listener));
}

static int connect_to(int fd, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)}; CHECK(inet_pton(AF_INET, peer_ip, &a.sin_addr) == 1);
    return connect(fd, (struct sockaddr *)&a, sizeof(a));
}
// An interrupted connect goes on in the background. The port answers no SYN while it is jammed.
static void signal_ends_connect(void) {
    enum { PORT = 16412 }; struct kicker k; double start;
    for (int timeout = 0; timeout < 2; ++timeout) {
        tell("jam %d", PORT + timeout); usleep(300000);
        int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0); if (timeout) set_timeout(fd, SO_SNDTIMEO, 5000);
        handle(SIGUSR1, timeout ? SA_RESTART : 0); kick_after(&k, SIGUSR1, 40000); start = now_sec();
        CHECK_ERRNO(connect_to(fd, PORT + timeout), EINTR); CHECK(now_sec() - start >= .039 && kick_over(&k) == 1);
        set_nonblock(fd, 1); CHECK_ERRNO(connect_to(fd, PORT + timeout), EALREADY); set_nonblock(fd, 0);
        set_timeout(fd, SO_SNDTIMEO, 60); CHECK_ERRNO(connect_to(fd, PORT + timeout), EALREADY); set_timeout(fd, SO_SNDTIMEO, 0);
        struct pollfd p = {.fd = fd, .events = POLLOUT}; CHECK(!poll(&p, 1, 0));
        // Another blocking connect waits for the same connection, across handlers with SA_RESTART.
        handle(SIGUSR1, SA_RESTART); atomic_store(&handled, 0); tell("unjam %d 100", PORT + timeout); kick_after(&k, SIGUSR1, 40000);
        CHECK(!connect_to(fd, PORT + timeout)); kick_over(&k); CHECK(atomic_load(&handled) >= 1);
        CHECK_ERRNO(connect_to(fd, PORT + timeout), EISCONN); CHECK(send(fd, "x", 1, 0) == 1 && !close(fd));
    }
    // Interrupted and left alone, it completes by itself.
    tell("jam %d", PORT + 2); usleep(300000); int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0);
    handle(SIGUSR1, 0); kick_after(&k, SIGUSR1, 40000); CHECK_ERRNO(connect_to(fd, PORT + 2), EINTR); kick_over(&k);
    tell("unjam %d 0", PORT + 2); struct pollfd p = {.fd = fd, .events = POLLOUT};
    CHECK(poll(&p, 1, 10000) == 1 && p.revents == POLLOUT && get_opt_int(fd, SOL_SOCKET, SO_ERROR) == 0 && send(fd, "x", 1, 0) == 1 && !close(fd));
}

static unsigned char *pattern(size_t n) { unsigned char *bytes = malloc(n); CHECK(bytes); for (size_t i = 0; i < n; ++i) bytes[i] = (unsigned char)(i % 251); return bytes; }
// The peer confirms a stream that is complete and has the right octets.
static void verified(int fd) { char reply; CHECK(!shutdown(fd, SHUT_WR) && recv(fd, &reply, 1, 0) == 1 && reply == 'k' && !close(fd)); }
// A send that has transferred something reports how much, with SA_RESTART and with a timeout as well.
static void signal_ends_partial_send(void) {
    enum { TOTAL = 64 << 20 }; unsigned char *bytes = pattern(TOTAL);
    for (int kind = 0; kind < 12; ++kind) {
        int fd = connect4(peer_ip, PEER_PORT, 0); if (kind % 3 == 2) set_timeout(fd, SO_SNDTIMEO, 20000);
        struct kicker k; handle(SIGUSR1, kind % 3 ? SA_RESTART : 0); atomic_store(&handled, 0); kick_after(&k, SIGUSR1, 150000);
        struct iovec v[2] = {{bytes, 100001}, {bytes + 100001, TOTAL - 100001}}; double start = now_sec();
        ssize_t n = kind & 1 ? writev(fd, v, 2) : send(fd, bytes, TOTAL, 0); double took = now_sec() - start; int sent = kick_over(&k);
        if (n <= 0 || n >= TOTAL || took < .14 || sent != 1) { fprintf(stderr, "kind %d: sent %zd of %d in %.0f ms, %d signals, errno %d\n", kind, n, TOTAL, took * 1e3, sent, errno); abort(); }
        tell("verify %d %zd", kind, n); set_timeout(fd, SO_RCVTIMEO, 20000); verified(fd);
    }
    free(bytes);
}

// Signals at any moment of any call, with and without SA_RESTART.
struct storm { pthread_t target, thread; atomic_int over; };
static void *storm_main(void *p) {
    struct storm *st = p; unsigned seed = 1;
    while (!atomic_load(&st->over)) { seed = seed * 1103515245 + 12345; CHECK(!pthread_kill(st->target, seed >> 16 & 3 ? SIGUSR1 : SIGUSR2)); usleep(seed >> 18 & 255); }
    return NULL;
}
static void storm_starts(struct storm *st) { handle(SIGUSR1, 0); handle(SIGUSR2, SA_RESTART); st->target = pthread_self(); atomic_store(&st->over, 0); CHECK(!pthread_create(&st->thread, NULL, storm_main, st)); }
static void storm_ends(struct storm *st) { atomic_store(&st->over, 1); CHECK(!pthread_join(st->thread, NULL)); }

// No octet is lost, doubled or out of place, and none is written after the call has returned.
static void storm_of_signals_on_data(void) {
    enum { IN = 1500000, OUT = 12000000, BLOCK = 40000 }; static unsigned char in[BLOCK + 1]; unsigned char *bytes = pattern(OUT); struct storm st;
    for (int timeout = 0; timeout < 2; ++timeout) {
        int fd = connect4(peer_ip, PEER_PORT, 0), interrupted = 0, expired = 0; if (timeout) { set_timeout(fd, SO_RCVTIMEO, 1); set_timeout(fd, SO_SNDTIMEO, 1); }
        tell("trickle %d %d", timeout, IN); storm_starts(&st); unsigned seed = 7;
        for (size_t at = 0; at < IN;) {
            seed = seed * 1103515245 + 12345; size_t want = 1 + (seed >> 16) % (seed >> 12 & 1 ? 100 : BLOCK); memset(in, 0xff, want + 1);
            struct iovec v[2] = {{in, want / 2}, {in + want / 2, want - want / 2}};
            ssize_t n = seed >> 13 & 1 ? recv(fd, in, want, 0) : readv(fd, v, 2);
            if (n < 0) { interrupted += errno == EINTR; expired += errno == EAGAIN; CHECK(errno == EINTR || (timeout && errno == EAGAIN)); CHECK(in[0] == 0xff && in[want - 1] == 0xff); continue; }
            CHECK(n > 0 && (size_t)n <= want && in[n] == 0xff);
            for (ssize_t i = 0; i < n; ++i) if (in[i] != (at + (size_t)i) % 251) { fprintf(stderr, "octet %zu is wrong, an earlier one is lost or doubled\n", at + (size_t)i); abort(); }
            at += (size_t)n;
        }
        tell("verify %d %d", timeout, OUT); int short_sends = 0;
        for (size_t at = 0; at < OUT;) {
            seed = seed * 1103515245 + 12345; size_t want = 1 + (seed >> 8) % 1000000; if (want > OUT - at) want = OUT - at;
            ssize_t n = send(fd, bytes + at, want, 0);
            if (n < 0) { interrupted += errno == EINTR; expired += errno == EAGAIN; CHECK(errno == EINTR || (timeout && errno == EAGAIN)); continue; }
            CHECK(n > 0 && (size_t)n <= want); short_sends += (size_t)n < want; at += (size_t)n;
        }
        storm_ends(&st); fprintf(stderr, "slowest storm: %d EINTR, %d EAGAIN, %d short sends\n", interrupted, expired, short_sends);
        CHECK(interrupted && short_sends); set_timeout(fd, SO_RCVTIMEO, 20000); verified(fd);
    }
    free(bytes);
}
// No connection is lost or taken twice.
static void storm_of_signals_on_connections(void) {
    enum { DIALS = 150, CONNECTS = 80 }; int listener = listen4(local_ip, LISTEN_PORT, 256, 1), interrupted = 0; struct storm st; char byte;
    for (int i = 0; i < DIALS; ++i) tell("hello %d %d %d", LISTEN_PORT, i, i * 7 % 900);
    static int seen[DIALS]; storm_starts(&st);
    for (int got = 0; got < DIALS;) {
        int child = accept(listener, NULL, NULL); if (child < 0) { CHECK(errno == EINTR); ++interrupted; continue; }
        ssize_t n; while ((n = recv(child, &byte, 1, 0)) < 0) CHECK(errno == EINTR);
        CHECK(n == 1 && (unsigned char)byte < DIALS && !seen[(unsigned char)byte]++ && !close(child)); ++got;
    }
    set_nonblock(listener, 1); CHECK_ERRNO(accept(listener, NULL, NULL), EAGAIN);
    for (int i = 0; i < CONNECTS; ++i) {
        int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0);
        if (connect_to(fd, PEER_PORT)) {
            CHECK(errno == EINTR); ++interrupted; struct pollfd p = {.fd = fd, .events = POLLOUT}; int ready;
            while ((ready = poll(&p, 1, 10000)) < 0) CHECK(errno == EINTR);
            CHECK(ready == 1 && p.revents == POLLOUT && get_opt_int(fd, SOL_SOCKET, SO_ERROR) == 0);
        }
        tell("send %d 1 0", i); ssize_t n; while ((n = recv(fd, &byte, 1, 0)) < 0) CHECK(errno == EINTR);
        CHECK(n == 1 && !close(fd));
    }
    storm_ends(&st); fprintf(stderr, "slowest storm: %d EINTR on connections\n", interrupted); CHECK(interrupted && !close(listener));
}

static const struct { const char *name; void (*run)(void); } CASES[] = {
    {"errqueue_beside_reader", errqueue_beside_reader},
    {"event_bits", event_bits},
    {"reset_after_the_end", reset_after_the_end},
    {"waits_with_masks", waits_with_masks},
    {"signal_ends_waits", signal_ends_waits},
    {"listen_again", listen_again},
    {"many_waiters", many_waiters},
    {"epoll_joined_while_waiting", epoll_joined_while_waiting},
    {"epoll_as_descriptor", epoll_as_descriptor},
    {"epoll_edges_in_epoll", epoll_edges_in_epoll},
    {"epoll_dup", epoll_dup},
    {"epoll_closed_by_vfork_child", epoll_closed_by_vfork_child},
    {"epoll_sleeps_until_the_event", epoll_sleeps_until_the_event},
    {"epoll_shared_by_threads", epoll_shared_by_threads},
    {"epoll_join_race", epoll_join_race},
    {"signal_ends_calls", signal_ends_calls},
    {"signal_ends_connect", signal_ends_connect},
    {"signal_ends_partial_send", signal_ends_partial_send},
    {"storm_of_signals_on_data", storm_of_signals_on_data},
    {"storm_of_signals_on_connections", storm_of_signals_on_connections},
};

int main(int argc, char **argv) {
    CHECK(argc == 4); peer_ip = argv[1]; local_ip = argv[2]; alarm(120);
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); ++i)
        if (!strcmp(CASES[i].name, argv[3])) { CASES[i].run(); tell("done"); return 0; }
    fprintf(stderr, "no case %s\n", argv[3]); return 2;
}
