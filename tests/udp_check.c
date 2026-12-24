// The server itself over UDP on 127.0.0.1: two stand-in games in a room, and how much it forwards.
#include <stdio.h>
#include <time.h>

#include "platform/platform.h"

#include "game.h"

static uint64_t relay_at;
static uint64_t now_ms(void) {
    struct timespec t;
    timespec_get(&t, TIME_UTC);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static int some_random(void *out, size_t n) {       // a test's: nothing here is secret
    static uint64_t s;
    if (!s) s = now_ms() | 1;
    for (size_t i = 0; i < n; i++) s ^= s << 13, s ^= s >> 7, s ^= s << 17, ((uint8_t *)out)[i] = (uint8_t)(s >> 16);
    return 1;
}
static void out(void *context, uint64_t from, const uint8_t *d, size_t n) { (void)from, plat_udp_send(context, relay_at, d, n); }

static void pump_once(Game *g, unsigned games, int wait_ms) {
    static uint8_t buf[RELAY_DATAGRAM + 1];
    uint64_t from;
    for (unsigned i = 0; i < games; i++) {
        int n;
        for (int k = 0; k < 256 && (n = plat_udp_recv(g[i].context, &from, buf, RELAY_DATAGRAM, k ? 0 : wait_ms)) > 0; k++)
            g_receive(&g[i], buf, (size_t)n, now_ms());
        g_tick(&g[i], now_ms());
    }
}
static void pump(Game *g, unsigned games, unsigned ms) {
    for (uint64_t end = now_ms() + ms; now_ms() < end;) pump_once(g, games, 1);
}

int main(int argc, char **argv) {
    static Game g[2];
    if (argc != 2) return 2;
    relay_at = plat_udp_address(PLAT_UDP_LOCALHOST, (uint16_t)atoi(argv[1]));
    for (int i = 0; i < 2; i++) {
        g[i].context = plat_udp_open(PLAT_UDP_LOCALHOST, 0, 4 << 20);
        g[i].random = some_random, g[i].send = out;
        strcpy(g[i].id, "R00M000000000001");
        g_keys(g[i].id, G_ROUNDS, g[i].name, g[i].secret);
    }
    g[0].key = "a key for the tests";
    g_start(&g[0], now_ms());
    pump(g, 1, 600);
    g_start(&g[1], now_ms());
    pump(g, 2, 600);
    if (g[0].state != G_MEMBER || g[1].state != G_MEMBER || g[0].roster != 3 || g[1].roster != 3) {
        printf("  not both in: %d %d, reasons %x %x\n", g[0].state, g[1].state, g[0].reason, g[1].reason);
        return 1;
    }
    // Only a few datagrams are on their way at a time. Sending without a limit overflows the system's receive buffer on a
    // slow or busy computer, and then the test measures that computer and not the server.
    unsigned sent = 0;
    uint64_t begun = now_ms();
    while (now_ms() < begun + 3000) {
        unsigned before = g[0].got + g[1].got;
        for (int i = 0; i < 40; i++) g_say(&g[0], g[1].self, 1000), g_say(&g[1], g[0].self, 1000);
        sent += 80;
        // What has not come after a while is lost.
        for (uint64_t late = now_ms() + 50; g[0].got + g[1].got < before + 80 && now_ms() < late;) pump_once(g, 2, 0);
    }
    pump(g, 2, 200);
    unsigned got = g[0].got + g[1].got;
    printf("  over sockets: %u of %u datagrams came, %u a second\n", got, sent, got * 10 / 32);
    return !(got >= sent / 100 * 99 && !g[0].got_wrong && !g[1].got_wrong && g[0].state == G_MEMBER);
}
