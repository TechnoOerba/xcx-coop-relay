// The co-op hub: one room's members and the forwarding between them. See coop_hub.h and docs/sim-online/hub.md.
#include "coop_hub.h"

#include <string.h>

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

// SipHash-2-4 (Aumasson and Bernstein) of `size` bytes under a 128-bit key: the keyed hash behind the cookies.
static uint64_t siphash(const uint64_t key[2], const uint8_t *bytes, size_t size) {
    uint64_t v0 = key[0] ^ 0x736f6d6570736575ull, v1 = key[1] ^ 0x646f72616e646f6dull;
    uint64_t v2 = key[0] ^ 0x6c7967656e657261ull, v3 = key[1] ^ 0x7465646279746573ull;
#define ROTL(x, b) ((x) << (b) | (x) >> (64 - (b)))
#define ROUND() \
    (v0 += v1, v1 = ROTL(v1, 13), v1 ^= v0, v0 = ROTL(v0, 32), v2 += v3, v3 = ROTL(v3, 16), v3 ^= v2, v0 += v3, \
     v3 = ROTL(v3, 21), v3 ^= v0, v2 += v1, v1 = ROTL(v1, 17), v1 ^= v2, v2 = ROTL(v2, 32))
    uint64_t last = (uint64_t)size << 56;
    size_t whole = size & ~(size_t)7;
    for (size_t i = 0; i < whole; i += 8) {
        uint64_t m = get64(bytes + i);
        v3 ^= m;
        ROUND(), ROUND();
        v0 ^= m;
    }
    for (size_t i = whole; i < size; i++) last |= (uint64_t)bytes[i] << (8 * (i - whole));
    v3 ^= last;
    ROUND(), ROUND();
    v0 ^= last;
    v2 ^= 0xff;
    ROUND(), ROUND(), ROUND(), ROUND();
#undef ROUND
#undef ROTL
    return v0 ^ v1 ^ v2 ^ v3;
}

// What a HELLO from this address with this nonce has to carry to take a seat in this room and generation. The hub
// keeps nothing per HELLO: the cookie is recomputed when it comes back.
static uint64_t cookie(const CoopHub *hub, uint64_t from, uint64_t nonce) {
    uint8_t in[24];
    put64(in, from);
    put64(in + 8, nonce);
    put64(in + 16, hub->config.generation);
    return siphash(hub->key, in, sizeof in);
}

// The time from `then` to `now`; none when the caller's clock handed in `now` before `then`.
static uint64_t passed(uint64_t now, uint64_t then) {
    return now > then ? now - then : 0;
}

static int member(const CoopHubSeat *s) {
    return s->state == COOP_HUB_SEAT_PROVISIONAL || s->state == COOP_HUB_SEAT_SEATED;
}

unsigned coop_hub_roster(const CoopHub *hub) {
    unsigned mask = 0;
    for (unsigned i = 0; i < COOP_MAX_PEERS; i++)
        if (hub->seat[i].state == COOP_HUB_SEAT_SEATED) mask |= 1u << i;
    return mask;
}

// A CONTROL datagram of the hub's own: `body` after a header from the hub (src 0) to peer id `dst` (0 for an address
// that holds no seat).
static void say(CoopHub *hub, uint64_t to, unsigned dst, const uint8_t *body, size_t size) {
    uint8_t out[COOP_HUB_CONTROL_MAX];
    CoopWireHeader h = {.version = COOP_WIRE_VERSION, .kind = COOP_WIRE_CONTROL, .dst = (uint8_t)dst,
                        .generation = hub->config.generation, .sequence = hub->sequence++, .parts = 1};
    if (size > sizeof out - COOP_WIRE_HEADER || !coop_wire_put(&h, out)) return;
    memcpy(out + COOP_WIRE_HEADER, body, size);
    hub->config.send(hub->config.context, to, out, COOP_WIRE_HEADER + size);
}

static void say_seat(CoopHub *hub, unsigned i, const uint8_t *body, size_t size) {
    say(hub, hub->seat[i].address, i + 1, body, size);
}

// To every seated member but `except` (a seat index; COOP_MAX_PEERS for none).
static void say_seated(CoopHub *hub, unsigned except, const uint8_t *body, size_t size) {
    for (unsigned i = 0; i < COOP_MAX_PEERS; i++)
        if (i != except && hub->seat[i].state == COOP_HUB_SEAT_SEATED) say_seat(hub, i, body, size);
}

static void say_end(CoopHub *hub, uint64_t to, unsigned dst, unsigned reason) {
    uint8_t body[COOP_HUB_ENDED_SIZE] = {COOP_HUB_END, (uint8_t)reason};
    say(hub, to, dst, body, sizeof body);
}

// The seating numbers as seat `to` is told them: the creator the real ones, anyone else each seat's last seated
// member's, so that a provisional seat shows nowhere but at the creator.
static void seatings(const CoopHub *hub, unsigned to, uint8_t out[COOP_MAX_PEERS]) {
    for (unsigned k = 0; k < COOP_MAX_PEERS; k++)
        out[k] = to + 1 == hub->creator ? hub->seat[k].seating : hub->seat[k].seated_as;
}

void coop_hub_close(CoopHub *hub, unsigned reason) {
    if (hub->ended) return;
    for (unsigned i = 0; i < COOP_MAX_PEERS; i++) {
        if (member(&hub->seat[i])) say_end(hub, hub->seat[i].address, i + 1, reason);
        hub->seat[i].state = COOP_HUB_SEAT_FREE;
    }
    hub->ended = 1;
}

// Seat i's member is gone. The creator takes the room with it. A seated member's seat is held when `hold` is set, and
// the other seated members are told; of a provisional seat only the creator knew.
static void leave(CoopHub *hub, unsigned i, unsigned reason, int hold, uint64_t now) {
    CoopHubSeat *s = &hub->seat[i];
    int seated = s->state == COOP_HUB_SEAT_SEATED;
    if (i + 1 == hub->creator) {
        s->state = COOP_HUB_SEAT_FREE;   // it knows; the others are told why
        coop_hub_close(hub, reason == COOP_HUB_LOST ? COOP_HUB_LOST : COOP_HUB_CLOSED);
        return;
    }
    s->state = seated && hold && hub->config.hold_ms ? COOP_HUB_SEAT_HELD : COOP_HUB_SEAT_FREE;
    s->since = now;
    uint8_t body[COOP_HUB_PEER_LEFT_SIZE] = {COOP_HUB_PEER_LEFT, (uint8_t)(i + 1), (uint8_t)reason,
                                             (uint8_t)coop_hub_roster(hub), s->seating};
    if (seated) say_seated(hub, COOP_MAX_PEERS, body, sizeof body);
    else say_seat(hub, hub->creator - 1u, body, sizeof body);
}

static void welcome(CoopHub *hub, unsigned i) {
    const CoopHubSeat *s = &hub->seat[i];
    uint8_t body[COOP_HUB_WELCOME_SIZE] = {COOP_HUB_WELCOME, (uint8_t)(i + 1), hub->creator, hub->config.capacity,
                                           (uint8_t)coop_hub_roster(hub)};
    put64(body + COOP_HUB_WELCOME_TOKEN, s->token);
    put64(body + COOP_HUB_WELCOME_NONCE, s->nonce);
    seatings(hub, i, body + COOP_HUB_WELCOME_SEATINGS);
    say_seat(hub, i, body, sizeof body);
}

// PEER_JOINED for seat i: to every seated member but `to`, or to seat `to` alone.
static void joined(CoopHub *hub, unsigned i, unsigned to, int everyone) {
    uint8_t body[COOP_HUB_PEER_JOINED_SIZE] = {COOP_HUB_PEER_JOINED, (uint8_t)(i + 1), (uint8_t)coop_hub_roster(hub),
                                               hub->seat[i].state == COOP_HUB_SEAT_SEATED, hub->seat[i].seating};
    if (everyone) say_seated(hub, to, body, sizeof body);
    else say_seat(hub, to, body, sizeof body);
}

static void full(CoopHub *hub, uint64_t from, uint64_t nonce) {
    uint8_t body[COOP_HUB_FULL_SIZE] = {COOP_HUB_FULL};
    put64(body + COOP_HUB_FULL_NONCE, nonce);
    say(hub, from, 0, body, sizeof body);
}

static void hello(CoopHub *hub, CoopHubSeat *bound, uint64_t from, const uint8_t *body, uint64_t now) {
    uint64_t nonce = get64(body + COOP_HUB_HELLO_NONCE);
    if (hub->config.challenge && get64(body + COOP_HUB_HELLO_COOKIE) != cookie(hub, from, nonce)) {
        // Nothing is kept, and the answer is no longer than the HELLO: whoever made up the address gains nothing.
        uint8_t ask[COOP_HUB_CHALLENGE_SIZE] = {COOP_HUB_CHALLENGE};
        put64(ask + COOP_HUB_CHALLENGE_NONCE, nonce);
        put64(ask + COOP_HUB_CHALLENGE_COOKIE, cookie(hub, from, nonce));
        say(hub, from, 0, ask, sizeof ask);
        return;
    }
    if (bound) {
        // The same HELLO again: its WELCOME was lost. Another nonce is a new game at an address whose seat is still
        // taken; it is told FULL until that seat is given up.
        if (bound->nonce == nonce) {
            bound->since = now;
            welcome(hub, (unsigned)(bound - hub->seat));
        } else {
            hub->dropped[COOP_HUB_DROP_HELLO]++;
            full(hub, from, nonce);
        }
        return;
    }
    for (unsigned k = 0; hub->config.confirm_seats && hub->config.host_mask && k < COOP_MAX_PEERS; k++)
        if (hub->seat[k].state == COOP_HUB_SEAT_PROVISIONAL &&
            (hub->seat[k].address & hub->config.host_mask) == (from & hub->config.host_mask)) {
            // One seat that waits per host. The HELLO is not answered, so its game keeps asking and gets a seat once
            // the other one is confirmed or taken back; two players behind one router join one after the other.
            hub->dropped[COOP_HUB_DROP_HOST_WAITS]++;
            return;
        }
    unsigned i = 0;
    while (i < hub->config.capacity && hub->seat[i].state != COOP_HUB_SEAT_FREE) i++;
    if (i == hub->config.capacity) {
        full(hub, from, nonce);
        return;
    }
    CoopHubSeat *s = &hub->seat[i];
    s->address = from, s->nonce = nonce, s->since = now, s->joined = now;
    s->token = hub->config.token(hub->config.token_context);
    s->seating = s->seating == 255 ? 1 : (uint8_t)(s->seating + 1);
    s->state = hub->config.confirm_seats ? COOP_HUB_SEAT_PROVISIONAL : COOP_HUB_SEAT_SEATED;
    if (s->state == COOP_HUB_SEAT_SEATED) s->seated_as = s->seating;
    welcome(hub, i);
    if (s->state == COOP_HUB_SEAT_SEATED) joined(hub, i, i, 1);
    else joined(hub, i, hub->creator - 1u, 0);
}

int coop_hub_seat(CoopHub *hub, unsigned peer, uint64_t now_ms) {
    if (peer < 1 || peer > COOP_MAX_PEERS || hub->seat[peer - 1].state != COOP_HUB_SEAT_PROVISIONAL) return 0;
    CoopHubSeat *s = &hub->seat[peer - 1];
    s->state = COOP_HUB_SEAT_SEATED;
    s->seated_as = s->seating;
    s->since = now_ms;
    joined(hub, peer - 1, COOP_MAX_PEERS, 1);
    return 1;
}

int coop_hub_refuse(CoopHub *hub, unsigned peer, uint64_t now_ms) {
    if (peer < 1 || peer > COOP_MAX_PEERS || hub->seat[peer - 1].state != COOP_HUB_SEAT_PROVISIONAL) return 0;
    say_end(hub, hub->seat[peer - 1].address, peer, COOP_HUB_REFUSED);
    leave(hub, peer - 1, COOP_HUB_REFUSED, 0, now_ms);
    return 1;
}

// A CONTROL datagram. `s` is the seat bound to its address, or NULL.
static void control(CoopHub *hub, CoopHubSeat *s, uint64_t from, const CoopWireHeader *h, const uint8_t *body,
                    size_t size, uint64_t now) {
    unsigned message = size ? body[0] : 0;
    if (h->parts != 1) {
        // Every control message fits one datagram, so a part of a split one is nothing the hub waits for.
        hub->dropped[COOP_HUB_DROP_MALFORMED]++;
        return;
    }
    if (message == COOP_HUB_HELLO) {
        // Its generation is not read: a joiner learns the room's from the header of its WELCOME.
        if (size != COOP_HUB_HELLO_SIZE || h->src || h->dst) hub->dropped[COOP_HUB_DROP_MALFORMED]++;
        else hello(hub, s, from, body, now);
        return;
    }
    if (!s) {
        // A game that missed its PEER_LEFT or END learns it from the answer to its next keep-alive.
        if (message == COOP_HUB_ALIVE && size == COOP_HUB_ALIVE_SIZE) say_end(hub, from, 0, COOP_HUB_NOT_MEMBER);
        hub->dropped[COOP_HUB_DROP_STRANGER]++;
        return;
    }
    unsigned i = (unsigned)(s - hub->seat);
    size_t want = message == COOP_HUB_KICK ? COOP_HUB_KICK_SIZE : message == COOP_HUB_END ? COOP_HUB_END_SIZE
                  : message == COOP_HUB_ALIVE ? COOP_HUB_ALIVE_SIZE : 0;
    int reason = h->src != i + 1 ? COOP_HUB_DROP_SRC
                 : h->generation != hub->config.generation ? COOP_HUB_DROP_GENERATION
                 : h->dst ? COOP_HUB_DROP_DST
                 : !want || size != want ? COOP_HUB_DROP_MALFORMED
                 : get64(body + COOP_HUB_TOKEN) != s->token ? COOP_HUB_DROP_TOKEN : -1;
    if (reason >= 0) {
        hub->dropped[reason]++;
        return;
    }
    s->since = now;
    if (message == COOP_HUB_ALIVE) {
        // The whole membership again, so that no PEER_JOINED or PEER_LEFT has to arrive: who is seated, each seat's
        // seating number, and for the creator, which seats wait for it.
        uint8_t answer[COOP_HUB_ALIVE_ANSWER_SIZE] = {COOP_HUB_ALIVE, hub->creator, (uint8_t)coop_hub_roster(hub)};
        for (unsigned k = 0; k < COOP_MAX_PEERS; k++)
            if (i + 1 == hub->creator && hub->seat[k].state == COOP_HUB_SEAT_PROVISIONAL)
                answer[COOP_HUB_ALIVE_PROVISIONAL] |= (uint8_t)(1u << k);
        seatings(hub, i, answer + COOP_HUB_ALIVE_SEATINGS);
        say_seat(hub, i, answer, sizeof answer);
    } else if (message == COOP_HUB_END) {
        leave(hub, i, COOP_HUB_LEFT, 1, now);
    } else {
        unsigned peer = body[COOP_HUB_KICK_PEER];
        if (i + 1 != hub->creator) hub->dropped[COOP_HUB_DROP_NOT_CREATOR]++;
        else if (peer < 1 || peer > COOP_MAX_PEERS || peer == hub->creator || !member(&hub->seat[peer - 1]) ||
                 hub->seat[peer - 1].seating != body[COOP_HUB_KICK_SEATING])   // the member meant has left
            hub->dropped[COOP_HUB_DROP_DST]++;
        else {
            say_end(hub, hub->seat[peer - 1].address, peer, COOP_HUB_KICKED);
            leave(hub, peer - 1, COOP_HUB_KICKED, 1, now);
        }
    }
}

void coop_hub_receive(CoopHub *hub, uint64_t from, const uint8_t *datagram, size_t size, uint64_t now_ms) {
    CoopWireHeader h;
    const uint8_t *body;
    size_t body_size;
    if (size > hub->config.datagram_max) {
        hub->dropped[COOP_HUB_DROP_OVERSIZE]++;
        return;
    }
    if (!coop_wire_get(datagram, size, &h, &body, &body_size)) {
        hub->dropped[COOP_HUB_DROP_MALFORMED]++;
        return;
    }
    if (hub->ended) {
        // A game that still asks for a seat or keeps one alive is told that the room is over. Both are longer than
        // the answer; nothing shorter gets one.
        if (h.kind == COOP_WIRE_CONTROL && h.parts == 1 &&
            ((body_size == COOP_HUB_HELLO_SIZE && body[0] == COOP_HUB_HELLO) ||
             (body_size == COOP_HUB_ALIVE_SIZE && body[0] == COOP_HUB_ALIVE)))
            say_end(hub, from, 0, COOP_HUB_CLOSED);
        hub->dropped[COOP_HUB_DROP_ENDED]++;
        return;
    }
    CoopHubSeat *s = NULL;
    for (unsigned i = 0; i < COOP_MAX_PEERS; i++)
        if (member(&hub->seat[i]) && hub->seat[i].address == from) s = &hub->seat[i];
    if (h.kind == COOP_WIRE_CONTROL) {
        control(hub, s, from, &h, body, body_size, now_ms);
        return;
    }
    if (!s) {
        hub->dropped[COOP_HUB_DROP_STRANGER]++;
        return;
    }
    unsigned i = (unsigned)(s - hub->seat);
    int provisional = s->state == COOP_HUB_SEAT_PROVISIONAL;
    const CoopHubSeat *to = h.dst >= 1 && h.dst <= COOP_MAX_PEERS ? &hub->seat[h.dst - 1] : NULL;
    int reason = h.src != i + 1 ? COOP_HUB_DROP_SRC
                 : h.generation != hub->config.generation ? COOP_HUB_DROP_GENERATION
                 : !h.dst && h.kind != COOP_WIRE_STATE ? COOP_HUB_DROP_TO_ALL
                 : !h.dst && provisional ? COOP_HUB_DROP_PROVISIONAL
                 : h.dst && (!to || to == s || !member(to)) ? COOP_HUB_DROP_DST
                 : h.dst && (provisional ? h.dst != hub->creator
                                         : to->state == COOP_HUB_SEAT_PROVISIONAL && i + 1 != hub->creator)
                       ? COOP_HUB_DROP_PROVISIONAL : -1;
    if (reason >= 0) {
        hub->dropped[reason]++;
        return;
    }
    s->since = now_ms;
    for (unsigned k = 0; k < COOP_MAX_PEERS; k++) {
        const CoopHubSeat *d = &hub->seat[k];
        if (h.dst ? d != to : d == s || d->state != COOP_HUB_SEAT_SEATED) continue;
        hub->config.send(hub->config.context, d->address, datagram, size);
        hub->forwarded++;
    }
}

void coop_hub_tick(CoopHub *hub, uint64_t now_ms) {
    for (unsigned i = 0; i < COOP_MAX_PEERS && !hub->ended; i++) {
        CoopHubSeat *s = &hub->seat[i];
        if (s->state == COOP_HUB_SEAT_HELD) {
            if (passed(now_ms, s->since) >= hub->config.hold_ms) s->state = COOP_HUB_SEAT_FREE;
        } else if (s->state == COOP_HUB_SEAT_PROVISIONAL && passed(now_ms, s->joined) >= hub->config.seat_ms) {
            say_end(hub, s->address, i + 1, COOP_HUB_NOT_SEATED);
            leave(hub, i, COOP_HUB_NOT_SEATED, 0, now_ms);
        } else if (member(s) && passed(now_ms, s->since) >= hub->config.loss_ms) {
            leave(hub, i, COOP_HUB_LOST, 1, now_ms);
        }
    }
}

int coop_hub_open(CoopHub *hub, const CoopHubConfig *config, uint64_t now_ms) {
    if (config->capacity < 2 || config->capacity > COOP_MAX_PEERS || !config->send || !config->token ||
        config->datagram_max < COOP_HUB_CONTROL_MAX || !config->loss_ms || (config->confirm_seats && !config->seat_ms))
        return 0;
    memset(hub, 0, sizeof *hub);   // seating numbers start again: a generation's are its own
    hub->config = *config;
    hub->key[0] = config->token(config->token_context);
    hub->key[1] = config->token(config->token_context);
    // The creator is the game that opened the room, not whoever says HELLO first: a joiner still repeating its HELLO
    // from the generation before, or a stranger, may well be heard before the creator's own.
    hub->creator = 1;
    hub->seat[0] = (CoopHubSeat){.state = COOP_HUB_SEAT_SEATED, .seating = 1, .seated_as = 1,
                                 .address = config->creator_address, .nonce = config->creator_nonce,
                                 .token = config->token(config->token_context), .since = now_ms, .joined = now_ms};
    return 1;
}
