// A stand-in for one game at a relay: what the game's own `relay` backend will do, without a game.
#ifndef GAME_H
#define GAME_H
#include <stdlib.h>
#include <string.h>

#include "mbedtls/sha256.h"
#include "relay.h"

enum { G_ASKING, G_LINKING, G_OPENING, G_HELLO, G_WAITING, G_MEMBER, G_OVER };
enum { G_ROOM_ID = 16, G_ROUNDS = 100000 };

// What a game makes from a room id: the room's name and the secret of its links to the relay (docs/protocol.md). PBKDF2
// with HMAC-SHA-256, so that somebody who saw the name can't try out room ids at any speed. Then a hash for each.
static inline int g_hmac(const mbedtls_sha256_context half[2], const uint8_t *in, size_t n, uint8_t out[32]) {
    int bad = 0;
    for (int i = 0; i < 2; i++) {
        mbedtls_sha256_context c;
        mbedtls_sha256_init(&c);
        mbedtls_sha256_clone(&c, &half[i]);
        bad |= mbedtls_sha256_update(&c, i ? out : in, i ? 32 : n) | mbedtls_sha256_finish(&c, out);
        mbedtls_sha256_free(&c);
    }
    return !bad;
}
static inline int g_keys(const char *id, unsigned rounds, uint8_t name[RELAY_NAME], uint8_t secret[RELAY_SECRET]) {
    static const char salt[] = "xcx co-op relay room 1";
    mbedtls_sha256_context half[2];
    uint8_t text[sizeof salt - 1 + 4] = {0}, u[32], slow[33];
    int ok = 1;
    for (int i = 0; i < 2; i++) {
        uint8_t pad[64];
        memset(pad, i ? 0x5c : 0x36, sizeof pad);
        for (int k = 0; k < G_ROOM_ID; k++) pad[k] ^= (uint8_t)id[k];
        mbedtls_sha256_init(&half[i]);
        ok &= !mbedtls_sha256_starts(&half[i], 0) && !mbedtls_sha256_update(&half[i], pad, sizeof pad);
    }
    memcpy(text, salt, sizeof salt - 1), text[sizeof text - 1] = 1;
    ok &= g_hmac(half, text, sizeof text, u);
    memcpy(slow, u, 32);
    while (ok && --rounds) {
        ok &= g_hmac(half, u, 32, u);
        for (int k = 0; k < 32; k++) slow[k] ^= u[k];
    }
    slow[32] = 1, ok &= !mbedtls_sha256(slow, 33, u, 0), memcpy(name, u, RELAY_NAME);
    slow[32] = 2, ok &= !mbedtls_sha256(slow, 33, secret, 0);
    return ok;
}

typedef struct {
    int state;
    unsigned reason;            // of NO, or of END | 0x100
    uint64_t address, nonce, cookie, token, said, alive;
    char id[G_ROOM_ID + 1];
    uint8_t name[RELAY_NAME], secret[RELAY_SECRET];     // made from the id by g_keys
    const char *key;            // set: opens the room
    uint64_t was;               // the token of its seat in the generation before. Set: opens the room again
    uint16_t opens;             // the generation it opens
    uint8_t other_pair;         // the pair secret of its invite: only games with the same one can link
    uint8_t heard_creator;      // its pair link with the creator is up
    uint8_t deaf;               // its pair links stay silent
    uint8_t seating[COOP_MAX_PEERS];
    uint8_t self, creator, roster, wrong_secret, quiet, hold;    // hold: says nothing once its link is up
    uint16_t generation;
    uint32_t sequence;
    CoopLink *link;
    unsigned got, got_wrong;    // forwarded datagrams that came
    unsigned from[COOP_MAX_PEERS + 1];
    int (*random)(void *, size_t);
    void (*send)(void *context, uint64_t from, const uint8_t *datagram, size_t size);
    void *context;
} Game;

static inline void g_put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static inline uint64_t g_get64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i); return v; }

static inline size_t g_frame(Game *g, unsigned kind, unsigned src, unsigned dst, unsigned generation, const void *body, size_t size,
                      uint8_t *out) {
    CoopWireHeader h = {.version = COOP_WIRE_VERSION, .kind = (uint8_t)kind, .src = (uint8_t)src, .dst = (uint8_t)dst,
                        .generation = (uint16_t)generation, .sequence = g->sequence++, .parts = 1};
    coop_wire_put(&h, out);
    memcpy(out + COOP_WIRE_HEADER, body, size);
    return COOP_WIRE_HEADER + size;
}

static inline void g_own(Game *g, const void *body, size_t size) {
    uint8_t out[RELAY_DATAGRAM];
    size_t n = g_frame(g, COOP_WIRE_LINK, 0, 0, 0, body, size, out);
    g->send(g->context, g->address, out, n);
}

static inline void g_link_out(void *context, const uint8_t *datagram, size_t size) { g_own(context, datagram, size); }

static inline void g_control(Game *g, unsigned message, const uint8_t *rest, size_t size) {
    uint8_t body[64] = {(uint8_t)message}, out[RELAY_DATAGRAM];
    size_t n = 1;
    if (message != COOP_HUB_HELLO) g_put64(body + 1, g->token), n = 9;
    if (size) memcpy(body + n, rest, size);
    n = g_frame(g, COOP_WIRE_CONTROL, message == COOP_HUB_HELLO ? 0 : g->self, 0, g->generation, body, n + size, out);
    coop_link_send(g->link, out, n);
}

static inline void g_ask(Game *g) {
    uint8_t body[RELAY_ASK_SIZE] = {RELAY_ASK, g->key ? RELAY_CREATE : RELAY_JOIN};
    g_put64(body + RELAY_ASK_NONCE, g->nonce);
    g_put64(body + RELAY_ASK_COOKIE, g->cookie);
    if (!g->key) memcpy(body + RELAY_ASK_NAME, g->name, RELAY_NAME);
    g_own(g, body, sizeof body);
}

static inline void g_start(Game *g, uint64_t now) {
    g->random(&g->nonce, sizeof g->nonce);
    if (!g->opens) g->opens = 7;
    g->state = G_ASKING, g->said = now;
    g_ask(g);
}

// Stands for a message of the pair links between games, which the relay forwards unread: `call` 1 from the joiner, 2 the
// creator's answer. It carries what the password of the real link is made from.
static inline void g_pair(Game *g, unsigned dst, unsigned call) {
    uint8_t body[20] = {0}, out[RELAY_DATAGRAM];
    if (g->deaf) return;
    memcpy(body, g->id, G_ROOM_ID);
    body[16] = g->self, body[17] = (uint8_t)call, body[18] = g->other_pair, body[19] = g->creator;
    size_t n = g_frame(g, COOP_WIRE_LINK, g->self, dst, g->generation, body, sizeof body, out);
    g->send(g->context, g->address, out, n);
}

// The creator: a joiner's pair link came up, or showed another secret.
static inline void g_seat(Game *g, unsigned peer, unsigned seating, unsigned yes) {
    uint8_t body[RELAY_SEAT_SIZE] = {RELAY_SEAT, (uint8_t)peer, (uint8_t)seating, (uint8_t)g->generation,
                                     (uint8_t)(g->generation >> 8), (uint8_t)yes}, out[RELAY_DATAGRAM];
    coop_link_send(g->link, out, g_frame(g, COOP_WIRE_LINK, 0, 0, 0, body, sizeof body, out));
}

// Something for one member (dst) or all: `size` bytes that begin with the sender's address.
static inline void g_say(Game *g, unsigned dst, size_t size) {
    uint8_t body[RELAY_DATAGRAM] = {0}, out[RELAY_DATAGRAM];
    memcpy(body, g->id, G_ROOM_ID);
    body[G_ROOM_ID] = g->self;
    size_t n = g_frame(g, dst ? COOP_WIRE_LINK : COOP_WIRE_STATE, g->self, dst, g->generation, body, size, out);
    g->send(g->context, g->address, out, n);
}

static inline void g_leave(Game *g) {
    g_control(g, COOP_HUB_END, (uint8_t[]){COOP_HUB_LEFT}, 1);
    g->state = G_OVER;
}

static inline void g_hello(Game *g) {
    uint8_t rest[16] = {0};
    g_put64(rest, g->nonce);
    g_control(g, COOP_HUB_HELLO, rest, sizeof rest);
}

static inline void g_open_room(Game *g) {
    uint8_t body[RELAY_OPEN_SIZE] = {g->was ? RELAY_REOPEN : RELAY_OPEN, COOP_MAX_PEERS, (uint8_t)g->opens,
                                     (uint8_t)(g->opens >> 8)}, out[RELAY_DATAGRAM];
    g_put64(body + RELAY_OPEN_NONCE, g->nonce);
    if (g->was) g_put64(body + RELAY_REOPEN_TOKEN, g->was);
    else memcpy(body + RELAY_OPEN_NAME, g->name, RELAY_NAME), memcpy(body + RELAY_OPEN_SECRET, g->secret, RELAY_SECRET);
    size_t n = g_frame(g, COOP_WIRE_LINK, 0, 0, 0, body, g->was ? RELAY_REOPEN_SIZE : RELAY_OPEN_SIZE, out);
    coop_link_send(g->link, out, n);
}

// The roster as the relay tells it. A joiner is in once it is on it AND its own link with the creator is up: the relay
// alone can't put a game into a room.
static inline void g_roster(Game *g, uint8_t roster) {
    g->roster = roster;
    if (g->state == G_WAITING && g->heard_creator && roster >> (g->self - 1) & 1) g->state = G_MEMBER;
}

static inline void g_told(Game *g, const CoopWireHeader *h, const uint8_t *b, size_t size) {
    if (g->state == G_OVER) return;
    if (h->kind == COOP_WIRE_LINK) {
        if (b[0] == RELAY_OPENED && size == RELAY_OPENED_SIZE && g->state == G_OPENING) g->state = G_HELLO, g_hello(g);
        else if (b[0] == RELAY_NO && size == RELAY_NO_SIZE) g->state = G_OVER, g->reason = b[RELAY_NO_REASON];
    } else if (h->kind == COOP_WIRE_CONTROL) {
        if (b[0] == COOP_HUB_WELCOME && g->state == G_HELLO && g_get64(b + COOP_HUB_WELCOME_NONCE) == g->nonce) {
            g->self = b[COOP_HUB_WELCOME_PEER], g->creator = b[COOP_HUB_WELCOME_CREATOR];
            g->state = g->self == g->creator ? G_MEMBER : G_WAITING;
            g->token = g_get64(b + COOP_HUB_WELCOME_TOKEN), g->roster = b[COOP_HUB_WELCOME_ROSTER];
            g->generation = h->generation;
            if (g->state == G_WAITING) g_pair(g, g->creator, 1);
        } else if (b[0] == COOP_HUB_PEER_JOINED) {
            g->seating[b[COOP_HUB_PEER_JOINED_PEER] - 1] = b[COOP_HUB_PEER_JOINED_SEATING];
            g_roster(g, b[COOP_HUB_PEER_JOINED_ROSTER]);
        } else if (b[0] == COOP_HUB_PEER_LEFT) g_roster(g, b[COOP_HUB_PEER_LEFT_ROSTER]);
        else if (b[0] == COOP_HUB_ALIVE && size == COOP_HUB_ALIVE_ANSWER_SIZE) {
            memcpy(g->seating, b + COOP_HUB_ALIVE_SEATINGS, COOP_MAX_PEERS);
            g_roster(g, b[COOP_HUB_ALIVE_ROSTER]);
        }
        else if (b[0] == COOP_HUB_FULL) g->state = G_OVER, g->reason = 0x200;
        else if (b[0] == COOP_HUB_END) g->state = G_OVER, g->reason = 0x100u | b[1];
    }
}

static inline void g_receive(Game *g, const uint8_t *datagram, size_t size, uint64_t now) {
    CoopWireHeader h;
    const uint8_t *b;
    size_t n;
    if (!coop_wire_get(datagram, size, &h, &b, &n) || !n) return;
    if (h.src && n == 20 && b[17] && !memcmp(b, g->id, G_ROOM_ID) && h.generation == g->generation) {
        int same = b[18] == g->other_pair && b[19] == g->creator;
        if (g->deaf || g->state < G_WAITING || g->state == G_OVER) return;
        if (b[17] == 1 && g->self == g->creator) {
            if (same) g_pair(g, h.src, 2);
            g_seat(g, h.src, g->seating[h.src - 1], same);
        } else if (b[17] == 2 && same && h.src == g->creator) g->heard_creator = 1, g_roster(g, g->roster);
        return;
    }
    if (h.src) {        // forwarded
        g->got++, g->from[h.src]++;
        if (n < 17 || memcmp(b, g->id, G_ROOM_ID) || b[16] != h.src) g->got_wrong++;
        return;
    }
    if (h.kind != COOP_WIRE_LINK) {
        g->got_wrong++;         // nothing else may come openly
        return;
    }
    if (b[0] >= 20 && g->link) {
        uint8_t m[COOP_LINK_MESSAGE];
        const uint8_t *inner;
        size_t k = coop_link_receive(g->link, b, n, now, m);
        if (k && coop_wire_get(m, k, &h, &inner, &n) && n) g_told(g, &h, inner, n);
    } else if (g->state == G_ASKING && n >= 9 && g_get64(b + RELAY_NONCE) == g->nonce) {
        if (b[0] == RELAY_CHALLENGE && n == RELAY_CHALLENGE_SIZE) {
            uint64_t cookie = g_get64(b + RELAY_CHALLENGE_COOKIE);
            if (cookie != g->cookie) g->cookie = cookie, g->said = now, g_ask(g);
        } else if (b[0] == RELAY_NO && n == RELAY_NO_SIZE) g->state = G_OVER, g->reason = b[RELAY_NO_REASON];
        else if (b[0] == RELAY_GO) {
            uint8_t secret[32];
            if (g->key) relay_key_secret(g->key, secret);
            else memcpy(secret, g->secret, sizeof secret);
            secret[0] ^= g->wrong_secret;
            CoopLinkConfig c = {.self = 2, .peer = 1, .creator = 1, .generation = g->key ? RELAY_CREATE : RELAY_JOIN,
                                .secret = secret, .secret_size = 32, .send = g_link_out, .random = g->random, .context = g};
            g->link = coop_link_open(&c, now);
            g->state = G_LINKING;
            coop_link_tick(g->link, now);
        }
    }
}

static inline void g_tick(Game *g, uint64_t now) {
    if (g->state == G_OVER || g->quiet) return;
    if (g->link) coop_link_tick(g->link, now);
    if (g->state == G_LINKING) {
        int s = coop_link_state(g->link);
        if (s == COOP_LINK_UP) g->state = g->key || g->was ? G_OPENING : G_HELLO, g->said = now - 500;
        else if (s >= COOP_LINK_REFUSED) g->state = G_OVER, g->reason = 0x300u | (unsigned)s;
    }
    if (g->state == G_WAITING && now - g->said >= 500) g->said = now, g_pair(g, g->creator, 1);
    if (g->state == G_MEMBER || g->state == G_WAITING) {
        if (now - g->alive >= 1000) g->alive = now, g_control(g, COOP_HUB_ALIVE, NULL, 0);
    } else if (now - g->said >= 500 && !(g->hold && g->state > G_LINKING)) {
        g->said = now;
        if (g->state == G_ASKING) g_ask(g);
        else if (g->state == G_OPENING) g_open_room(g);
        else if (g->state == G_HELLO) g_hello(g);
    }
}

static inline void g_free(Game *g) { coop_link_close(g->link), g->link = NULL; }
#endif
