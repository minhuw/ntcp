// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#include "common.h"

int main(int argc, char **argv) {
    CHECK(argc == 3);
    int server = !strcmp(argv[1], "server"), eth = !strcmp(argv[2], "af-packet"), l = -1;
    if (server) { l = listen4("10.73.0.1", 16419, 4, 0); puts("READY"); fflush(stdout); }
    for (int round = 0; round < 2; ++round) {
        int fd = server ? accept(l, NULL, NULL) : connect4("10.73.0.1", 16419, 0); CHECK(fd >= 0);
        set_timeos(fd, 10000000);
        if (!server && !round) { CHECK(get_opt_int(fd, IPPROTO_IP, IP_MTU) == 1500); puts("CONNECTED"); fflush(stdout); CHECK(getchar() == 'x'); }
        echo_round(fd, server, 120000, (unsigned)round);
        int mtu = get_opt_int(fd, IPPROTO_IP, IP_MTU);
        if (eth) CHECK(mtu == 600);
        printf("%s round=%d mtu=%d\n", argv[1], round, mtu); fflush(stdout);
        finish_conn(fd);
    }
    if (server) CHECK(!close(l));
    return 0;
}
