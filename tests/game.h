// A stand-in for one game at a relay: what the game's own `relay` backend will do, without a game.
#ifndef GAME_H
#define GAME_H
#include <stdlib.h>
#include <string.h>

#include "relay.h"

enum { G_ASKING, G_LINKING, G_OPENING, G_HELLO, G_MEMBER, G_OVER };

typedef struct {
    int state;
    unsigned reason;            // of NO, or of END | 0x100
    uint64_t address, nonce, cookie, token, said, alive;
    char id[RELAY_ROOM_ID + 1];
    const char *key;            // set: opens the room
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
    if (!g->key) relay_room_name(g->id, body + RELAY_ASK_NAME);
    g_own(g, body, sizeof body);
}

static inline void g_start(Game *g, uint64_t now) {
    g->random(&g->nonce, sizeof g->nonce);
    g->state = G_ASKING, g->said = now;
    g_ask(g);
}

// Something for one member (dst) or all: `size` bytes that begin with the sender's address.
static inline void g_say(Game *g, unsigned dst, size_t size) {
    uint8_t body[RELAY_DATAGRAM] = {0}, out[RELAY_DATAGRAM];
    memcpy(body, g->id, RELAY_ROOM_ID);
    body[RELAY_ROOM_ID] = g->self;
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
    uint8_t body[RELAY_OPEN_SIZE] = {RELAY_OPEN, COOP_MAX_PEERS, 7, 0}, out[RELAY_DATAGRAM];
    g_put64(body + RELAY_OPEN_NONCE, g->nonce);
    memcpy(body + RELAY_OPEN_ID, g->id, RELAY_ROOM_ID);
    size_t n = g_frame(g, COOP_WIRE_LINK, 0, 0, 0, body, sizeof body, out);
    coop_link_send(g->link, out, n);
}

static inline void g_told(Game *g, const CoopWireHeader *h, const uint8_t *b, size_t size) {
    if (h->kind == COOP_WIRE_LINK) {
        if (b[0] == RELAY_OPENED && size == RELAY_OPENED_SIZE && g->state == G_OPENING) g->state = G_HELLO, g_hello(g);
        else if (b[0] == RELAY_NO && size == RELAY_NO_SIZE) g->state = G_OVER, g->reason = b[RELAY_NO_REASON];
    } else if (h->kind == COOP_WIRE_CONTROL) {
        if (b[0] == COOP_HUB_WELCOME && g->state == G_HELLO && g_get64(b + COOP_HUB_WELCOME_NONCE) == g->nonce) {
            g->state = G_MEMBER, g->self = b[COOP_HUB_WELCOME_PEER], g->creator = b[COOP_HUB_WELCOME_CREATOR];
            g->token = g_get64(b + COOP_HUB_WELCOME_TOKEN), g->roster = b[COOP_HUB_WELCOME_ROSTER];
            g->generation = h->generation;
        } else if (b[0] == COOP_HUB_PEER_JOINED) g->roster = b[COOP_HUB_PEER_JOINED_ROSTER];
        else if (b[0] == COOP_HUB_PEER_LEFT) g->roster = b[COOP_HUB_PEER_LEFT_ROSTER];
        else if (b[0] == COOP_HUB_ALIVE && size > 2) g->roster = b[2];
        else if (b[0] == COOP_HUB_FULL) g->state = G_OVER, g->reason = 0x200;
        else if (b[0] == COOP_HUB_END) g->state = G_OVER, g->reason = 0x100u | b[1];
    }
}

static inline void g_receive(Game *g, const uint8_t *datagram, size_t size, uint64_t now) {
    CoopWireHeader h;
    const uint8_t *b;
    size_t n;
    if (!coop_wire_get(datagram, size, &h, &b, &n) || !n) return;
    if (h.src) {        // forwarded
        g->got++, g->from[h.src]++;
        if (n < 17 || memcmp(b, g->id, RELAY_ROOM_ID) || b[16] != h.src) g->got_wrong++;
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
            else relay_room_secret(g->id, secret);
            secret[0] ^= g->wrong_secret;
            CoopLinkConfig c = {.self = 2, .peer = 1, .generation = g->key ? RELAY_CREATE : RELAY_JOIN, .secret = secret,
                                .secret_size = 32, .send = g_link_out, .random = g->random, .context = g};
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
        if (s == COOP_LINK_UP) g->state = g->key ? G_OPENING : G_HELLO, g->said = now - 500;
        else if (s >= COOP_LINK_REFUSED) g->state = G_OVER, g->reason = 0x300u | (unsigned)s;
    }
    if (g->state == G_MEMBER) {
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
