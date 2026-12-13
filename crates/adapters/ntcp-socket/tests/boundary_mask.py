#!/usr/bin/env python3
"""Deterministic C boundary contract: signal cancellation and missing dlsym."""
import re, subprocess, tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / 'src'


def main():
    decls = '\n'.join(
        subprocess.check_output(['cc', '-E', '-P', '-I', str(SOURCE), str(SOURCE / name)], text=True)
        for name in ('boundary.c', 'stdio.c', 'variadic.c')
    )
    stubs, seen = [], set()
    for res, name, args in re.findall(r'extern\s+([\w\s\*]+?)\s+(ntcp_\w+)\s*(\([^;]*\))\s*;', decls):
        res = ' '.join(res.split())
        if name in seen: continue
        seen.add(name)
        call = f"probe({int(name.startswith('ntcp_boundary_'))})"
        stubs.append(f'{res} {name}{args} {{ {call}; }}' if res == 'void' else f'{res} {name}{args} {{ return {call}; }}')
    harness = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
static void *test_dlsym(void *, const char *);
#define dlsym test_dlsym
#include "boundary.c"
#include "stdio.c"
#include "variadic.c"
#undef dlsym
static void *test_dlsym(void *h, const char *n) { return !strcmp(n, "epoll_pwait2") ? NULL : dlsym(h, n); }
static _Thread_local int probing, exercise;
static atomic_int waiting;
static int wait_epfd, managed, signal_fd, cleaned, signal_count;
static void signal_io(int sig) { (void)sig; char b; assert(probing && ntcp_c_read(signal_fd, &b, 1) == 1); ++signal_count; }
static int probe(int cls) {
    int st; pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &st); assert(st == PTHREAD_CANCEL_DISABLE);
    if (!exercise) return cls ? managed : 17;
    if (probing) return 0; // Native fd classification inside the handler.
    probing = 1; assert(!pthread_cancel(pthread_self()) && !raise(SIGUSR1)); probing = 0; errno = EDOM;
    return cls ? managed : 17;
}
STUBS
static void cleanup(void *p) { (void)p; assert(!probing); ++cleaned; }
static void *worker(void *p) {
    int op = (int)(intptr_t)p; exercise = 1;
    struct pollfd fd = {.fd = signal_fd, .events = POLLIN}; fd_set set; FD_ZERO(&set); FD_SET(signal_fd, &set);
    struct epoll_event ev; struct timespec zero = {0};
    pthread_cleanup_push(cleanup, NULL);
    switch (op) {
    case 0: ntcp_c_poll(&fd, 1, 0); break;
    case 1: ntcp_c_select(signal_fd + 1, &set, NULL, NULL, NULL); break;
    case 2: ntcp_c_socket(AF_UNIX, SOCK_STREAM, 0); break;
    case 3: ntcp_c_setsockopt(-1, 0, 0, NULL, 0); break;
    case 4: ntcp_c_dup(-1); break;
    case 5: ntcp_c_epoll_ctl(-1, 0, -1, NULL); break;
    case 6: ntcp_variadic_fcntl(-1, F_GETFL); break;
    case 7: ntcp_variadic_ioctl(-1, FIOCLEX); break;
    case 8: ntcp_c_fdopen(-1, "r"); break;
    case 9: assert(ntcp_c_epoll_pwait2(-1, &ev, 1, &zero, NULL) == 17); break;
    case 10: ntcp_c_sendfile(-1, -1, NULL, 1); break;
    case 11: ntcp_c_sendfile64(-1, -1, NULL, 1); break;
    case 12: ntcp_c_splice(-1, NULL, -1, NULL, 1, 0); break;
    }
    pthread_testcancel(); assert(!"pending cancellation was lost");
    pthread_cleanup_pop(0); return NULL;
}
static void *kernel_wait(void *p) {
    (void)p; struct epoll_event ev; pthread_cleanup_push(cleanup, NULL); atomic_store(&waiting, 1);
    ntcp_c_epoll_pwait2(wait_epfd, &ev, 1, NULL, NULL); assert(!"blocking fallback returned");
    pthread_cleanup_pop(0); return NULL;
}
int main(void) {
    struct sigaction act = {.sa_handler = signal_io}; sigemptyset(&act.sa_mask); assert(!sigaction(SIGUSR1, &act, NULL));
    signal_fd = open("/dev/zero", O_RDONLY); assert(signal_fd >= 0 && !real_epoll_pwait2);
    for (managed = 0; managed <= 1; ++managed)
        for (int op = 0; op <= 12; ++op) {
            if (!managed && op == 9) continue;
            pthread_t th; void *res; cleaned = 0;
            assert(!pthread_create(&th, NULL, worker, (void *)(intptr_t)op) && !pthread_join(th, &res) && res == PTHREAD_CANCELED && cleaned == 1);
        }
    managed = 0; int epfd = syscall(SYS_epoll_create1, 0), st; wait_epfd = epfd;
    struct epoll_event ev; struct timespec zero = {0}; sigset_t mask; sigemptyset(&mask);
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &st);
    assert(ntcp_c_epoll_pwait2(epfd, &ev, 1, &zero, &mask) == 0);
    pthread_setcancelstate(st, NULL); assert(signal_count >= 19);
    pthread_t th; void *res; cleaned = 0; assert(!pthread_create(&th, NULL, kernel_wait, NULL));
    while (!atomic_load(&waiting)) sched_yield();
    usleep(20000); assert(!pthread_cancel(th) && !pthread_join(th, &res) && res == PTHREAD_CANCELED && cleaned == 1);
    syscall(SYS_close, epfd); syscall(SYS_close, signal_fd);
    puts("PASS C masks classifiers/exports against signal cancellation and missing epoll_pwait2");
}
'''.replace('STUBS', '\n'.join(stubs))
    with tempfile.TemporaryDirectory(prefix='ntcp-mask-') as directory:
        path = Path(directory); (path / 'mask.c').write_text(harness)
        subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-O2', '-pthread',
                        '-fexceptions', '-I', str(SOURCE), str(path / 'mask.c'), '-ldl', '-o', str(path / 'mask')], check=True)
        subprocess.run([str(path / 'mask')], check=True, timeout=20)


if __name__ == '__main__': main()
