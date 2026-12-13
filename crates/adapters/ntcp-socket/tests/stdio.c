// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>

static atomic_int reading;
static int cancelled_cleanup;
static void reader_cleanup(void *p) { ++*(int *)p; }

static void *managed_reader(void *p) {
    char byte; pthread_cleanup_push(reader_cleanup, &cancelled_cleanup);
    atomic_store(&reading, 1); ssize_t r = read(*(int *)p, &byte, 1); (void)r;
    pthread_testcancel(); // Explicit C cancellation point after Rust has released all lifetimes.
    pthread_cleanup_pop(0); return NULL;
}
static void managed_cancel_safety(void) {
    int fd = connect4("10.73.0.1", 16380, 0); pthread_t th; void *res;
    CHECK(!pthread_create(&th, NULL, managed_reader, &fd));
    while (!atomic_load(&reading)) sched_yield();
    usleep(20000);
    CHECK(!pthread_cancel(th) && !shutdown(fd, SHUT_RD) && !pthread_join(th, &res) &&
          res == PTHREAD_CANCELED && cancelled_cleanup == 1 && !close(fd));
}
static void many_cookies(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0);
    enum { STREAMS = 1200 }; static FILE *streams[STREAMS];
    for (size_t i = 0; i < STREAMS; ++i) { streams[i] = fdopen(fd, "r+"); CHECK(streams[i] && fileno(streams[i]) == fd); }
    CHECK(fcntl(fd, F_GETFD) >= 0 && !fclose(streams[0]));
    for (size_t i = 1; i < STREAMS; ++i) CHECK(fclose(streams[i]) == EOF && errno == EBADF);
    fd = socket(AF_INET, SOCK_STREAM, 0); CHECK(fd >= 0);
    FILE *s = fdopen(fd, "r+"); CHECK(s && !fclose(s));
}

int main(int argc, char **argv) {
    CHECK(argc == 2 || (argc == 3 && !strcmp(argv[2], "--managed"))); signal(SIGPIPE, SIG_IGN);
    int fd = connect4("10.73.0.1", 16380, 0); char reply[32];
    errno = 0; CHECK(!fdopen(fd, "invalid") && errno == EINVAL && fcntl(fd, F_GETFD) >= 0);
    FILE *f = fdopen(fd, argv[1]);
    CHECK(f && fileno(f) == fd && fileno_unlocked(f) == fd && fputs("PING\r\n", f) >= 0 && !fflush(f));
    CHECK(fgets(reply, sizeof(reply), f) && !strcmp(reply, "+PONG\r\n"));
    CHECK_ERRNO(fseek(f, 0, SEEK_SET), ESPIPE); clearerr(f);
    size_t size = 256 * 1024; unsigned char *data = malloc(size), *copy = malloc(size); CHECK(data && copy);
    for (size_t i = 0; i < size; ++i) data[i] = (unsigned char)i;
    CHECK(fwrite(data, 1, size, f) == size && !fflush(f) && fread(copy, 1, size, f) == size && !memcmp(data, copy, size));
    free(data); free(copy); CHECK(!fclose(f)); CHECK_ERRNO(fcntl(fd, F_GETFD), EBADF);

    // Closing/reusing a FILE's fd must not redirect callbacks or fclose.
    fd = connect4("10.73.0.1", 16380, 0); f = fdopen(fd, "r+"); CHECK(f && !close(fd));
    int repl = socket(AF_INET, SOCK_STREAM, 0); CHECK(repl >= 0);
    if (repl != fd) CHECK(dup2(repl, fd) == fd && !close(repl));
    if (argc == 3) {
        CHECK(fputs("do not redirect", f) >= 0 && fflush(f) == EOF && errno == EBADF &&
              fclose(f) == EOF && errno == EBADF && fcntl(fd, F_GETFD) >= 0 && !close(fd));
        many_cookies(); managed_cancel_safety();
    } else CHECK(!fclose(f));

    FILE *native = tmpfile();
    CHECK(native && fileno(native) >= 0 && fputs("native", native) >= 0 && !fflush(native));
    rewind(native); CHECK(fgets(reply, sizeof(reply), native) && !strcmp(reply, "native") && !fclose(native));
    puts("PASS stdio buffering, binary payload, identity, ownership, reuse and native FILE"); return 0;
}
