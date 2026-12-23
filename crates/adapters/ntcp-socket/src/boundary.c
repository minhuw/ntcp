// Native cancellation points live entirely in C: POSIX forced unwind must
// never cross a Rust frame. Internal runtime operations still use raw syscalls.
#define _GNU_SOURCE
#include "boundary.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

// Initial-exec TLS cannot allocate or take loader locks in a signal handler.
static _Thread_local int internal __attribute__((tls_model("initial-exec")));
void ntcp_set_internal(int value) { internal = value; }

extern int ntcp_boundary_socket(int, int);
extern int ntcp_boundary_fd(int);
extern int ntcp_boundary_epoll(int);
extern int ntcp_boundary_epoll_close(int);
extern int ntcp_boundary_epoll_heard(int, struct epoll_event *, int);
extern int ntcp_boundary_poll(const struct pollfd *, nfds_t);
extern int ntcp_boundary_select(int, const fd_set *, const fd_set *, const fd_set *);
extern int ntcp_boundary_native_enter(void);
extern void ntcp_boundary_native_exit(void);

static void ensure_boundary(void);

#define MANAGED(type, name, args) do { \
    return NTCP_RUST_CALL(type, ntcp_managed_##name args); \
} while (0)

#define WRAP_SYSCALL(ret, name, params, args, check, fallback) \
    extern ret ntcp_managed_##name params; \
    static ret (*_Atomic real_##name) params; \
    ret ntcp_c_##name params { \
        ensure_boundary(); \
        if (internal) { MANAGED(ret, name, args); } \
        if (!real_##name) { fallback; } \
        if (!(NTCP_RUST_CALL(int, check))) return real_##name args; \
        MANAGED(ret, name, args); \
    }

#define WRAP_MANAGED(ret, name, params, args) \
    extern ret ntcp_managed_##name params; \
    ret ntcp_c_##name params { MANAGED(ret, name, args); }

#define NO_FALLBACK errno = ENOSYS; return -1

WRAP_SYSCALL(ssize_t, read, (int fd, void *p, size_t n), (fd, p, n), ntcp_boundary_fd(fd), return syscall(SYS_read, fd, p, n))
WRAP_SYSCALL(ssize_t, write, (int fd, const void *p, size_t n), (fd, p, n), ntcp_boundary_fd(fd), return syscall(SYS_write, fd, p, n))
WRAP_SYSCALL(ssize_t, readv, (int fd, const struct iovec *v, int n), (fd, v, n), ntcp_boundary_fd(fd), return syscall(SYS_readv, fd, v, n))
WRAP_SYSCALL(ssize_t, writev, (int fd, const struct iovec *v, int n), (fd, v, n), ntcp_boundary_fd(fd), return syscall(SYS_writev, fd, v, n))
WRAP_SYSCALL(ssize_t, send, (int fd, const void *p, size_t n, int flags), (fd, p, n, flags), ntcp_boundary_fd(fd), return syscall(SYS_sendto, fd, p, n, flags, 0, 0))
WRAP_SYSCALL(ssize_t, recv, (int fd, void *p, size_t n, int flags), (fd, p, n, flags), ntcp_boundary_fd(fd), return syscall(SYS_recvfrom, fd, p, n, flags, 0, 0))
WRAP_SYSCALL(ssize_t, sendto, (int fd, const void *p, size_t n, int flags, const struct sockaddr *addr, socklen_t len), (fd, p, n, flags, addr, len), ntcp_boundary_fd(fd), return syscall(SYS_sendto, fd, p, n, flags, addr, len))
WRAP_SYSCALL(ssize_t, recvfrom, (int fd, void *p, size_t n, int flags, struct sockaddr *addr, socklen_t *len), (fd, p, n, flags, addr, len), ntcp_boundary_fd(fd), return syscall(SYS_recvfrom, fd, p, n, flags, addr, len))
WRAP_SYSCALL(ssize_t, sendmsg, (int fd, const struct msghdr *p, int flags), (fd, p, flags), ntcp_boundary_fd(fd), return syscall(SYS_sendmsg, fd, p, flags))
WRAP_SYSCALL(ssize_t, recvmsg, (int fd, struct msghdr *p, int flags), (fd, p, flags), ntcp_boundary_fd(fd), return syscall(SYS_recvmsg, fd, p, flags))
WRAP_SYSCALL(int, accept, (int fd, struct sockaddr *p, socklen_t *len), (fd, p, len), ntcp_boundary_fd(fd), return syscall(SYS_accept, fd, p, len))
WRAP_SYSCALL(int, accept4, (int fd, struct sockaddr *p, socklen_t *len, int flags), (fd, p, len, flags), ntcp_boundary_fd(fd), return syscall(SYS_accept4, fd, p, len, flags))
WRAP_SYSCALL(int, connect, (int fd, const struct sockaddr *p, socklen_t len), (fd, p, len), ntcp_boundary_fd(fd), return syscall(SYS_connect, fd, p, len))
WRAP_SYSCALL(int, poll, (struct pollfd *p, nfds_t n, int timeout), (p, n, timeout), ntcp_boundary_poll(p, n), return syscall(SYS_poll, p, n, timeout))
WRAP_SYSCALL(int, ppoll, (struct pollfd *p, nfds_t n, const struct timespec *t, const sigset_t *mask), (p, n, t, mask), ntcp_boundary_poll(p, n), NO_FALLBACK)
WRAP_SYSCALL(int, select, (int n, fd_set *r, fd_set *w, fd_set *e, struct timeval *t), (n, r, w, e, t), ntcp_boundary_select(n, r, w, e), return syscall(SYS_select, n, r, w, e, t))
WRAP_SYSCALL(int, pselect, (int n, fd_set *r, fd_set *w, fd_set *e, const struct timespec *t, const sigset_t *mask), (n, r, w, e, t, mask), ntcp_boundary_select(n, r, w, e), NO_FALLBACK)
WRAP_SYSCALL(ssize_t, __read_chk, (int fd, void *p, size_t n, size_t size), (fd, p, n, size), ntcp_boundary_fd(fd), NO_FALLBACK)
WRAP_SYSCALL(ssize_t, __recv_chk, (int fd, void *p, size_t n, size_t size, int flags), (fd, p, n, size, flags), ntcp_boundary_fd(fd), NO_FALLBACK)
WRAP_SYSCALL(ssize_t, __recvfrom_chk, (int fd, void *p, size_t n, size_t size, int flags, struct sockaddr *addr, socklen_t *len), (fd, p, n, size, flags, addr, len), ntcp_boundary_fd(fd), NO_FALLBACK)
WRAP_SYSCALL(int, __poll_chk, (struct pollfd *p, nfds_t n, int timeout, size_t size), (p, n, timeout, size), ntcp_boundary_poll(p, n), NO_FALLBACK)
WRAP_SYSCALL(int, __ppoll_chk, (struct pollfd *p, nfds_t n, const struct timespec *t, const sigset_t *mask, size_t size), (p, n, t, mask, size), ntcp_boundary_poll(p, n), NO_FALLBACK)

// Non-cancellation libc APIs also need a C mask: a signal handler can enter
// a native cancellation point while any of these Rust frames is interrupted.
WRAP_MANAGED(int, bind, (int fd, const struct sockaddr *p, socklen_t len), (fd, p, len))
WRAP_MANAGED(int, listen, (int fd, int backlog), (fd, backlog))
WRAP_MANAGED(int, shutdown, (int fd, int how), (fd, how))
WRAP_MANAGED(int, getsockname, (int fd, struct sockaddr *p, socklen_t *len), (fd, p, len))
WRAP_MANAGED(int, getpeername, (int fd, struct sockaddr *p, socklen_t *len), (fd, p, len))
WRAP_MANAGED(int, setsockopt, (int fd, int level, int name, const void *p, socklen_t len), (fd, level, name, p, len))
WRAP_MANAGED(int, getsockopt, (int fd, int level, int name, void *p, socklen_t *len), (fd, level, name, p, len))
WRAP_MANAGED(int, dup, (int fd), (fd))
WRAP_MANAGED(int, dup2, (int fd, int new), (fd, new))
WRAP_MANAGED(int, dup3, (int fd, int new, int flags), (fd, new, flags))
WRAP_MANAGED(int, epoll_create, (int size), (size))
WRAP_MANAGED(int, epoll_create1, (int flags), (flags))
WRAP_MANAGED(int, epoll_ctl, (int epfd, int op, int fd, struct epoll_event *p), (epfd, op, fd, p))

extern int ntcp_managed_close(int fd);
static int (*_Atomic real_close)(int fd);
static void native_close_cleanup(void *unused) {
    (void)unused;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    ntcp_boundary_native_exit();
}
int ntcp_c_close(int fd) {
    ensure_boundary();
    if (internal) return syscall(SYS_close, fd);
    int state;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state);
    int native = ntcp_boundary_native_enter();
    if (!native || ntcp_boundary_fd(fd) || ntcp_boundary_epoll_close(fd)) {
        if (native) ntcp_boundary_native_exit();
        pthread_setcancelstate(state, NULL);
        MANAGED(int, close, (fd));
    }
    int result, saved;
    pthread_cleanup_push(native_close_cleanup, NULL);
    pthread_setcancelstate(state, NULL);
    result = real_close ? real_close(fd) : syscall(SYS_close, fd);
    saved = errno;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);
    pthread_cleanup_pop(1);
    pthread_setcancelstate(state, NULL);
    errno = saved;
    return result;
}

// An epoll may become ours while a thread waits on it in the kernel. Its bell then ends that
// wait, and with no event for the caller what is left of the wait goes on as one of ours.
static int epoll_joined(int fd, struct epoll_event *p, int *n) {
    if (*n <= 0 || !(NTCP_RUST_CALL(int, ntcp_boundary_epoll(fd)))) return 0;
    *n = NTCP_RUST_CALL(int, ntcp_boundary_epoll_heard(fd, p, *n));
    return *n == 0;
}
static void clock_start(struct timespec *t) { clock_gettime(CLOCK_MONOTONIC, t); }
static struct timespec time_left(struct timespec budget, const struct timespec *start) {
    struct timespec now;
    clock_start(&now);
    int64_t spent = (now.tv_sec - start->tv_sec) * INT64_C(1000000000) + now.tv_nsec - start->tv_nsec;
    budget.tv_sec -= spent / 1000000000;
    budget.tv_nsec -= spent % 1000000000;
    if (budget.tv_nsec < 0) { budget.tv_nsec += 1000000000; --budget.tv_sec; }
    return budget.tv_sec < 0 ? (struct timespec){0} : budget;
}
static int ms_left(int timeout, const struct timespec *start) {
    struct timespec left = time_left((struct timespec){timeout / 1000, timeout % 1000 * 1000000L}, start);
    return left.tv_sec * 1000 + (left.tv_nsec + 999999) / 1000000;
}

#define WRAP_EPOLL(name, params, args, fallback) \
    extern int ntcp_managed_##name params; \
    static int (*_Atomic real_##name) params; \
    int ntcp_c_##name params { \
        ensure_boundary(); \
        if (internal || NTCP_RUST_CALL(int, ntcp_boundary_epoll(fd))) { MANAGED(int, name, args); } \
        if (!real_##name) { fallback; } \
        struct timespec start; \
        if (timeout > 0) clock_start(&start); \
        int n = real_##name args; \
        if (!epoll_joined(fd, p, &n)) return n; \
        if (timeout > 0) timeout = ms_left(timeout, &start); \
        MANAGED(int, name, args); \
    }
WRAP_EPOLL(epoll_wait, (int fd, struct epoll_event *p, int max, int timeout), (fd, p, max, timeout), return syscall(SYS_epoll_wait, fd, p, max, timeout))
WRAP_EPOLL(epoll_pwait, (int fd, struct epoll_event *p, int max, int timeout, const sigset_t *mask), (fd, p, max, timeout, mask), NO_FALLBACK)

extern int ntcp_managed_epoll_pwait2(int fd, struct epoll_event *p, int max, const struct timespec *t, const sigset_t *mask);
static int (*_Atomic real_epoll_pwait2)(int fd, struct epoll_event *p, int max, const struct timespec *t, const sigset_t *mask);
static int native_epoll_pwait2(int fd, struct epoll_event *p, int max, const struct timespec *t, const sigset_t *mask) {
    if (real_epoll_pwait2) return real_epoll_pwait2(fd, p, max, t, mask);
#ifdef SYS_epoll_pwait2
    int type;
    pthread_testcancel();
    pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, &type);
    int result = syscall(SYS_epoll_pwait2, fd, p, max, t, mask, _NSIG / 8);
    int saved = errno;
    pthread_setcanceltype(type, NULL);
    pthread_testcancel();
    errno = saved;
    return result;
#else
    errno = ENOSYS;
    return -1;
#endif
}
int ntcp_c_epoll_pwait2(int fd, struct epoll_event *p, int max, const struct timespec *t, const sigset_t *mask) {
    ensure_boundary();
    if (internal || NTCP_RUST_CALL(int, ntcp_boundary_epoll(fd))) { MANAGED(int, epoll_pwait2, (fd, p, max, t, mask)); }
    struct timespec start, left;
    if (t) clock_start(&start);
    int n = native_epoll_pwait2(fd, p, max, t, mask);
    if (!epoll_joined(fd, p, &n)) return n;
    if (t) { left = time_left(*t, &start); t = &left; }
    MANAGED(int, epoll_pwait2, (fd, p, max, t, mask));
}

extern int ntcp_managed_socket(int, int, int);
static int (*_Atomic real_socket)(int, int, int);
int ntcp_c_socket(int domain, int kind, int protocol) {
    ensure_boundary();
    if (!real_socket || internal) return syscall(SYS_socket, domain, kind, protocol);
    int res = NTCP_RUST_CALL(int, ntcp_boundary_socket(domain, kind));
    if (res < 0) return -1;
    if (res == 0) return real_socket(domain, kind, protocol);
    MANAGED(int, socket, (domain, kind, protocol));
}

// Explicit plugin socket creation does not change native socket classification.
extern int ntcp_packet_managed_socket(int, int, int);
#pragma weak ntcp_packet_managed_socket
int ntcp_c_packet_socket(int domain, int kind, int protocol) {
    if (!ntcp_packet_managed_socket) { errno = ENOSYS; return -1; }
    return NTCP_RUST_CALL(int, ntcp_packet_managed_socket(domain, kind, protocol));
}

extern ssize_t ntcp_managed_sendfile(int, int, off_t *, size_t);
extern ssize_t ntcp_managed_splice(int, loff_t *, int, loff_t *, size_t, unsigned int);
static ssize_t (*_Atomic real_sendfile)(int, int, off_t *, size_t);
static ssize_t (*_Atomic real_sendfile64)(int, int, off64_t *, size_t);
static ssize_t (*_Atomic real_splice)(int, loff_t *, int, loff_t *, size_t, unsigned int);

ssize_t ntcp_c_sendfile(int out, int in, off_t *offset, size_t n) {
    ensure_boundary();
    if (internal || !real_sendfile) return syscall(SYS_sendfile, out, in, offset, n);
    if (!(NTCP_RUST_CALL(int, ntcp_boundary_fd(out))) && !(NTCP_RUST_CALL(int, ntcp_boundary_fd(in))))
        return real_sendfile(out, in, offset, n);
    MANAGED(ssize_t, sendfile, (out, in, offset, n));
}
ssize_t ntcp_c_sendfile64(int out, int in, off64_t *offset, size_t n) {
    ensure_boundary();
    if (internal || !real_sendfile64) return syscall(SYS_sendfile, out, in, offset, n);
    if (!(NTCP_RUST_CALL(int, ntcp_boundary_fd(out))) && !(NTCP_RUST_CALL(int, ntcp_boundary_fd(in))))
        return real_sendfile64(out, in, offset, n);
    MANAGED(ssize_t, sendfile, (out, in, (off_t *)offset, n));
}
ssize_t ntcp_c_splice(int in, loff_t *inoff, int out, loff_t *outoff, size_t n, unsigned int flags) {
    ensure_boundary();
    if (internal || !real_splice) return syscall(SYS_splice, in, inoff, out, outoff, n, flags);
    if (!(NTCP_RUST_CALL(int, ntcp_boundary_fd(in))) && !(NTCP_RUST_CALL(int, ntcp_boundary_fd(out))))
        return real_splice(in, inoff, out, outoff, n, flags);
    MANAGED(ssize_t, splice, (in, inoff, out, outoff, n, flags));
}

static _Atomic int initialized;
static _Thread_local int resolving;
#define RESOLVE(name) real_##name = dlsym(RTLD_NEXT, #name)

__attribute__((constructor)) static void resolve_boundary(void) {
    resolving = 1;
    RESOLVE(sendfile); RESOLVE(sendfile64); RESOLVE(splice); RESOLVE(socket);
    RESOLVE(read); RESOLVE(write); RESOLVE(readv); RESOLVE(writev);
    RESOLVE(send); RESOLVE(recv); RESOLVE(sendto); RESOLVE(recvfrom);
    RESOLVE(sendmsg); RESOLVE(recvmsg); RESOLVE(accept); RESOLVE(accept4);
    RESOLVE(connect); RESOLVE(close); RESOLVE(poll); RESOLVE(ppoll);
    RESOLVE(select); RESOLVE(pselect); RESOLVE(epoll_wait); RESOLVE(epoll_pwait);
    RESOLVE(epoll_pwait2); RESOLVE(__read_chk); RESOLVE(__recv_chk);
    RESOLVE(__recvfrom_chk); RESOLVE(__poll_chk); RESOLVE(__ppoll_chk);
    resolving = 0;
    atomic_store(&initialized, 1);
}

static void ensure_boundary(void) {
    if (!atomic_load(&initialized) && !resolving) resolve_boundary();
}
