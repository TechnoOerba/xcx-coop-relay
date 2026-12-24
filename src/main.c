// The relay server: one UDP socket, one thread, and the settings (README.md). Everything else is in relay.c.
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include "platform/platform.h"
#include "relay.h"

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
static int random_bytes(void *out, size_t n) {
    return BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}
static uint64_t now_ms(void) { return GetTickCount64(); }
static void rest(void) { Sleep(20); }
#else
#include <sys/random.h>
static int random_bytes(void *out, size_t n) {
    uint8_t *p = out;
    while (n) {
        ssize_t k = getrandom(p, n, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return 0;
        p += k, n -= (size_t)k;
    }
    return 1;
}
static uint64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static void rest(void) { nanosleep(&(struct timespec){.tv_nsec = 20000000}, NULL); }
#endif

#ifndef RELAY_VERSION
#define RELAY_VERSION "unreleased"
#endif

enum { TICK_MS = 50, WAIT_MS = 20, SOCKET_BUFFER = 8 << 20 };

static volatile sig_atomic_t stopping;
static void stop(int signal) { (void)signal, stopping = 1; }

static void out(void *context, uint64_t to, const uint8_t *datagram, size_t size) {
    plat_udp_send(*(PlatUdp **)context, to, datagram, size);
}

typedef struct {
    RelayConfig relay;
    uint32_t ip4;
    unsigned port, log_seconds;
    char key[RELAY_KEY_MAX + 1];
} Settings;

static int number(const char *text, unsigned low, unsigned high, unsigned *value) {
    char *end;
    errno = 0;
    unsigned long v = strtoul(text, &end, 10);
    if (*text < '0' || *text > '9' || *end || errno || v < low || v > high) return 0;
    *value = (unsigned)v;
    return 1;
}

static int address(const char *text, uint32_t *ip4) {
    unsigned a, b, c, d;
    char more;
    if (sscanf(text, "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &more) != 4 || (a | b | c | d) > 255) return 0;
    *ip4 = a << 24 | b << 16 | c << 8 | d;
    return 1;
}

static int set(Settings *s, const char *name, const char *value) {
    unsigned kb, minutes, seconds;
    if (!strcmp(name, "listen")) return address(value, &s->ip4);
    if (!strcmp(name, "port")) return number(value, 0, 65535, &s->port);
    if (!strcmp(name, "rooms")) return number(value, 1, 10000, &s->relay.rooms);
    if (!strcmp(name, "rooms_per_address")) return number(value, 1, 10000, &s->relay.rooms_per_ip);
    if (!strcmp(name, "joins_per_minute")) return number(value, 1, 6000, &s->relay.joins_per_minute);
    if (!strcmp(name, "joining_at_once")) return number(value, 2, 10000, &s->relay.connecting);
    if (!strcmp(name, "links_per_second")) return number(value, 1, 1000, &s->relay.links_per_second);
    if (!strcmp(name, "log_seconds")) return number(value, 0, 86400, &s->log_seconds);
    if (!strcmp(name, "room_kilobytes_per_second"))
        return number(value, 10, 1000000, &kb) && (s->relay.room_bytes = kb * 1000, 1);
    if (!strcmp(name, "all_kilobytes_per_second"))
        return number(value, 10, 4000000, &kb) && (s->relay.all_bytes = kb * 1000, 1);
    if (!strcmp(name, "close_empty_after_minutes"))
        return number(value, 1, 10000, &minutes) && (s->relay.alone_ms = minutes * 60000, 1);
    if (!strcmp(name, "reopen_seconds"))
        return number(value, 0, 3600, &seconds) && (s->relay.reopen_ms = seconds * 1000, 1);
    if (!strcmp(name, "key")) {
        size_t n = strlen(value);
        if (n < RELAY_KEY_MIN || n > RELAY_KEY_MAX) return 0;
        memcpy(s->key, value, n + 1);
        s->relay.key = s->key;
        return 1;
    }
    return 0;
}

// name = value lines; # begins a comment line. 0 after saying what is wrong, without repeating a value: it may be the key.
static int settings(Settings *s, const char *path) {
    char line[512];
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "can't read the settings file %s\n", path);
        return 0;
    }
    for (int n = 1; fgets(line, sizeof line, f); n++) {
        if (!strchr(line, '\n') && !feof(f)) {
            fprintf(stderr, "%s, line %d: too long\n", path, n);
            fclose(f);
            return 0;
        }
        char *p = line + strspn(line, " \t"), *end = p + strlen(p);
        while (end > p && strchr(" \t\r\n", end[-1])) *--end = 0;
        if (!*p || *p == '#') continue;
        char *value = strchr(p, '='), *stop_at = value;
        if (value) {
            *value++ = 0;
            value += strspn(value, " \t");
            while (stop_at > p && strchr(" \t", stop_at[-1])) *--stop_at = 0;
        }
        // a comment behind a value would be taken for part of it, of the key without a word
        if (!value || *value == '#' || strstr(value, " #") || strstr(value, "\t#") || !set(s, p, value)) {
            fprintf(stderr, "%s, line %d: not a setting, or not a value it can have\n", path, n);
            fclose(f);
            return 0;
        }
    }
    int bad = ferror(f);
    fclose(f);
    if (bad) fprintf(stderr, "can't read the settings file %s\n", path);
    return !bad;
}

static void report(const RelayStats *s) {
    printf("rooms %u links %u joining %u | opened %llu joined %llu refused %llu | forwarded %llu (%llu kB) | dropped: "
           "over budget %llu, open control %llu, strangers %llu, malformed %llu\n", s->rooms, s->links, s->connecting,
           (unsigned long long)s->opened, (unsigned long long)s->joined, (unsigned long long)s->refused,
           (unsigned long long)s->forwarded, (unsigned long long)s->forwarded_bytes / 1000,
           (unsigned long long)s->over_budget, (unsigned long long)s->open_control,
           (unsigned long long)s->strangers, (unsigned long long)s->malformed);
    fflush(stdout);
}

int main(int argc, char **argv) {
    static uint8_t buf[RELAY_DATAGRAM + 1];
    static Settings s;
    s.relay = relay_defaults(), s.port = 26900, s.log_seconds = 60;
    if (argc == 2 && !strcmp(argv[1], "--version")) {
        printf("coop-relay %s\n", RELAY_VERSION);
        return 0;
    }
    if (argc != 2) {
        fprintf(stderr, "usage: coop-relay SETTINGS-FILE, or coop-relay --version\n");
        return 2;
    }
    if (!settings(&s, argv[1])) return 2;
    PlatUdp *u = plat_udp_open(s.ip4, (uint16_t)s.port, SOCKET_BUFFER);
    if (!u) {
        fprintf(stderr, "can't listen on UDP port %u\n", s.port);
        return 1;
    }
    s.relay.random = random_bytes, s.relay.send = out, s.relay.context = &u;
    uint64_t ticked = now_ms(), told = ticked;
    Relay *r = relay_open(&s.relay, ticked);
    if (!r) {
        fprintf(stderr, "can't start: no memory or no random numbers\n");
        return 1;
    }
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    printf("listening on UDP port %u; %s\n", plat_udp_port(u),
           s.relay.key ? "games with the key can open rooms" : "no key is set, so no rooms can be opened");
    fflush(stdout);
    int failed = 0, errors = 0;
    uint64_t worked = ticked;       // when the socket last did
    while (!stopping) {
        uint64_t from;
        int n = plat_udp_recv(u, &from, buf, RELAY_DATAGRAM, WAIT_MS);
        uint64_t now = now_ms();
        errors = n < 0 ? errors + 1 : 0;
        if (n >= 0) worked = now;
        else if (now - worked >= 10000) {
            failed = 1;
            break;
        } else if (errors > 20) rest();        // a few may be somebody's doing, and must not slow the rest down
        if (n > 0) relay_receive(r, from, buf, (size_t)n, now);
        if (now - ticked >= TICK_MS) relay_tick(r, now), ticked = now;
        if (s.log_seconds && now - told >= s.log_seconds * 1000ull) {
            RelayStats now_is = relay_stats(r);
            report(&now_is);
            told = now;
        }
    }
    RelayStats last = relay_stats(r);
    report(&last);
    relay_close(r);
    plat_udp_close(u);
    if (failed) fprintf(stderr, "the socket stopped working\n");
    return failed;
}
