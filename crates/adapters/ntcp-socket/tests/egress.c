// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"
#include <pthread.h>

#define FLOWS 4
static pthread_barrier_t barrier;
struct flow { int fd, server; };

static void *exchange(void *arg) {
    struct flow *f = arg; set_timeos(f->fd, 10000000); pthread_barrier_wait(&barrier);
    for (unsigned r = 0; r < 2; ++r) { echo_round(f->fd, f->server, 150000, r); if (!f->server && !r) usleep(20000); }
    finish_conn(f->fd); return NULL;
}

int main(int argc, char **argv) {
    int server = argc > 1 && !strcmp(argv[1], "--server"), l = -1;
    if (server) { l = listen4("10.73.0.1", 16417, FLOWS, 1); puts("READY"); fflush(stdout); }
    CHECK(!pthread_barrier_init(&barrier, NULL, FLOWS));
    pthread_t threads[FLOWS]; struct flow flows[FLOWS];
    for (int i = 0; i < FLOWS; ++i) {
        int fd = server ? accept(l, NULL, NULL) : connect4("10.73.0.1", 16417, 0); CHECK(fd >= 0);
        flows[i] = (struct flow){fd, server}; CHECK(!pthread_create(&threads[i], NULL, exchange, &flows[i]));
    }
    for (int i = 0; i < FLOWS; ++i) CHECK(!pthread_join(threads[i], NULL));
    if (server) CHECK(!close(l));
    CHECK(!pthread_barrier_destroy(&barrier));
    return 0;
}
