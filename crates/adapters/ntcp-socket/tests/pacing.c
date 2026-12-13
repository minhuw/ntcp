// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--invalid")) { CHECK_ERRNO(socket(AF_INET, SOCK_STREAM, 0), EINVAL); return 0; }
    int server = argc > 1 && !strcmp(argv[1], "--server"), fd;
    if (server) {
        int l = listen4("10.73.0.1", 16417, 4, 1); puts("READY"); fflush(stdout);
        fd = accept(l, NULL, NULL); CHECK(fd >= 0 && !close(l));
    } else fd = connect4("10.73.0.1", 16417, 0);
    set_timeos(fd, 10000000);
    for (unsigned r = 0; r < 2; ++r) { echo_round(fd, server, 150000, r); if (!server && !r) usleep(20000); }
    finish_conn(fd);
    return 0;
}
