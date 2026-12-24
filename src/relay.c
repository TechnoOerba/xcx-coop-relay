// The co-op relay (relay.h, docs/protocol.md).
#include "relay.h"

#include <stdlib.h>
#include <string.h>

#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

enum {
    SELF = 1, GAME = 2,         // the two ends of a link to the relay
    COOKIE_MS = 30000,
    CONNECT_MS = 10000,         // a link that is not up by then is given up
    SILENT_MS = 3000,           // and one whose game has not begun it, by then
    SEAT_MS = 10000,            // a link whose game has no seat by then is closed
    GRACE_MS = 1000,            // the hub notices a silent member first, and says so
    JOINERS = 4096,             // network addresses whose joins are counted, in groups of WAYS
    WAYS = 4,
    BUCKETS = 4096,             // of the connections, by address
    COST_MORE = 60,             // what a datagram costs beside its bytes: headers below ours, and
    COST_LEAST = 300,           // the work of sending it, which a tiny one takes as much of as a full one
    SAYS_PER_SECOND = 20,       // control messages of one game
};

// So many a second, with a second's worth at once. What one spends may take it below 0.
typedef struct {
    int64_t left;
    uint64_t filled;
} Bucket;

typedef struct {
    int used;
    uint8_t name[RELAY_NAME], secret[32];
    CoopHub hub;
    Relay *relay;
    uint32_t ip4;               // of the game that opened it
    uint64_t alone;             // since when its creator is alone; 0: it is not
    uint64_t ended;             // when it ended; it stays a while to say so to games that ask
    Bucket most, share;         // its own limit; and its part of what the server forwards, which no other room can use up
} Room;

typedef struct {
    CoopLink *link;
    uint8_t service;
    uint8_t called;             // its game has called
    uint8_t begun;              // and the exchange goes on
    uint64_t nonce, opened;
    Room *room;
} Side;

// One game's address. The link in use, and one that would take its place.
typedef struct Conn {
    struct Conn *next;          // in its bucket
    uint64_t address;
    Relay *relay;
    Side now, coming;
    uint64_t heard;             // when the link in use last carried a message
    uint64_t seated;            // when its game last had a seat, or the link came up
    int had_seat;               // on this link
    Bucket share;               // its part of the room's limit
    Bucket says;                // control messages
} Conn;

typedef struct {
    uint32_t ip4;
    uint64_t full;              // when all its joins are available again; 0: a free entry
} Joiner;

struct Relay {
    RelayConfig config;
    uint8_t cookie_key[32], open_secret[32];
    uint64_t mix;               // of the two tables below, so that nobody can choose addresses that share a place
    Room *room;
    Conn *bucket[BUCKETS];
    Joiner joiner[JOINERS];
    Bucket all;
    Bucket begin[2];            // exchanges begun: for RELAY_JOIN, for RELAY_CREATE
    int64_t cost;               // of what the hub sent since this was set to 0
    unsigned creating;          // of stats.connecting, those that would open a room
    uint32_t sequence;
    uint64_t now;
    RelayStats stats;
};

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void refill(Bucket *b, uint64_t per_second, uint64_t now) {
    if (now - b->filled >= 1000) {
        b->left += (int64_t)per_second;
        b->filled = now;
    } else {
        uint64_t more = (now - b->filled) * per_second / 1000;
        b->left += (int64_t)more;
        b->filled += (more * 1000 + per_second - 1) / per_second;   // the time those took; the rest counts next time
    }
    if (b->left > (int64_t)per_second) b->left = (int64_t)per_second;
}

static void spend(Bucket *b, int64_t cost, int64_t per_second) {
    b->left = b->left - cost < -per_second ? -per_second : b->left - cost;
}

static uint32_t ip_of(uint64_t address) { return (uint32_t)(address >> 16); }

// ---- what is made from the room id and the relay key

static int digest(const char *label, const void *bytes, size_t size, uint8_t out[32]) {
    uint8_t text[32 + RELAY_KEY_MAX];
    size_t n = strlen(label) + 1;
    if (n > 32 || size > RELAY_KEY_MAX) return 0;
    memcpy(text, label, n);
    memcpy(text + n, bytes, size);
    int bad = mbedtls_sha256(text, n + size, out, 0);
    mbedtls_platform_zeroize(text, sizeof text);
    return !bad;
}

int relay_room_name(const char id[RELAY_ROOM_ID], uint8_t name[RELAY_NAME]) {
    uint8_t all[32];
    if (!digest("xcx co-op relay room name 1", id, RELAY_ROOM_ID, all)) return 0;
    memcpy(name, all, RELAY_NAME);
    return 1;
}

int relay_room_secret(const char id[RELAY_ROOM_ID], uint8_t secret[32]) {
    return digest("xcx co-op relay room link 1", id, RELAY_ROOM_ID, secret);
}

int relay_key_secret(const char *key, uint8_t secret[32]) {
    size_t n = strlen(key);
    return n >= RELAY_KEY_MIN && n <= RELAY_KEY_MAX && digest("xcx co-op relay open 1", key, n, secret);
}

static int id_valid(const char id[RELAY_ROOM_ID]) {
    for (int i = 0; i < RELAY_ROOM_ID; i++)
        if (!id[i] || !strchr("0123456789ABCDEFGHJKMNPQRSTVWXYZ", id[i])) return 0;
    return 1;
}

// ---- sending

// One of the relay's own messages, with the header in front.
static size_t own(Relay *r, const uint8_t *body, size_t size, uint8_t out[RELAY_DATAGRAM]) {
    CoopWireHeader h = {.version = COOP_WIRE_VERSION, .kind = COOP_WIRE_LINK, .parts = 1, .sequence = r->sequence++};
    if (size > RELAY_DATAGRAM - COOP_WIRE_HEADER || !coop_wire_put(&h, out)) return 0;
    memcpy(out + COOP_WIRE_HEADER, body, size);
    return COOP_WIRE_HEADER + size;
}

static void say(Relay *r, uint64_t to, const uint8_t *body, size_t size) {
    uint8_t out[RELAY_DATAGRAM];
    size_t n = own(r, body, size, out);
    if (n) r->config.send(r->config.context, to, out, n);
}

static void link_out(void *context, const uint8_t *datagram, size_t size) {
    Conn *c = context;
    say(c->relay, c->address, datagram, size);
}

static void say_no(Relay *r, uint64_t to, uint64_t nonce, unsigned reason, CoopLink *inside) {
    uint8_t body[RELAY_NO_SIZE] = {RELAY_NO}, out[RELAY_DATAGRAM];
    put64(body + RELAY_NONCE, nonce);
    body[RELAY_NO_REASON] = (uint8_t)reason;
    r->stats.refused++;
    if (inside) coop_link_send(inside, out, own(r, body, sizeof body, out));
    else say(r, to, body, sizeof body);
}

static Conn *find(const Relay *r, uint64_t address);

// What a room's hub sends: its own messages through the link of the game they are for, or not at all.
static void hub_out(void *context, uint64_t to, const uint8_t *datagram, size_t size) {
    Room *room = context;
    Relay *r = room->relay;
    if (datagram[2] == COOP_WIRE_CONTROL) {
        Conn *c = find(r, to);
        if (c && c->now.link && c->now.room == room) coop_link_send(c->now.link, datagram, size);
        return;
    }
    r->config.send(r->config.context, to, datagram, size);
    r->stats.forwarded++, r->stats.forwarded_bytes += size;
    r->cost += size + COST_MORE > COST_LEAST ? (int64_t)size + COST_MORE : COST_LEAST;
}

// ---- connections

static unsigned place(const Relay *r, uint64_t of) {
    of = (of ^ r->mix) * (r->mix | 1);
    of = (of ^ of >> 32) * 0x9e3779b97f4a7c15ull;
    return (unsigned)(of >> 40);
}

static unsigned bucket_of(const Relay *r, uint64_t address) { return place(r, address) % BUCKETS; }

static Conn *find(const Relay *r, uint64_t address) {
    Conn *c = r->bucket[bucket_of(r, address)];
    while (c && c->address != address) c = c->next;
    return c;
}

// The game of the link in use is gone: its hub is told in its name, so that its seat doesn't wait for the hub's own
// clock, and nobody who sends with its address can keep the seat.
static void retire(Conn *c) {
    Room *room = c->now.room;
    for (unsigned i = 0; room && !room->ended && i < COOP_MAX_PEERS; i++) {
        const CoopHubSeat *s = &room->hub.seat[i];
        if (s->state != COOP_HUB_SEAT_SEATED || s->address != c->address) continue;
        uint8_t end[COOP_WIRE_HEADER + COOP_HUB_END_SIZE] = {0};
        CoopWireHeader h = {.version = COOP_WIRE_VERSION, .kind = COOP_WIRE_CONTROL, .src = (uint8_t)(i + 1),
                            .generation = room->hub.config.generation, .parts = 1};
        coop_wire_put(&h, end);
        end[COOP_WIRE_HEADER] = COOP_HUB_END;
        put64(end + COOP_WIRE_HEADER + COOP_HUB_TOKEN, s->token);
        end[COOP_WIRE_HEADER + COOP_HUB_END_SIZE - 1] = COOP_HUB_LEFT;
        coop_hub_receive(&room->hub, c->address, end, sizeof end, c->relay->now);
        break;
    }
    if (c->now.link) c->relay->stats.links--;
    coop_link_close(c->now.link);
    memset(&c->now, 0, sizeof c->now);
}

// A game with a seat keeps its link unless the new one is for the same room, which only somebody who holds that room's
// id can bring up. Otherwise the relay key, or another room's id, would be enough to put a member out from its path.
static int may_replace(const Conn *c, unsigned service, const Room *room) {
    return !c->now.link || !c->now.room || c->now.room->ended || (service == RELAY_JOIN && c->now.room == room);
}

static void give_up(Conn *c) {
    if (c->coming.link) c->relay->stats.connecting--, c->relay->creating -= c->coming.service == RELAY_CREATE;
    coop_link_close(c->coming.link);
    memset(&c->coming, 0, sizeof c->coming);
}

// Whether this network address may begin another link now: joins_per_minute, that many at once.
static int may_join(Relay *r, uint32_t ip4) {
    unsigned at = place(r, ip4) % (JOINERS / WAYS) * WAYS;
    uint64_t each = 60000 / r->config.joins_per_minute;
    Joiner *j = &r->joiner[at];
    for (unsigned i = 0; i < WAYS; i++) {
        Joiner *k = &r->joiner[at + i];
        if (k->full && k->ip4 == ip4) {
            j = k;
            break;
        }
        if (k->full < j->full) j = k;   // of the others, the one that is forgiven soonest
    }
    j->ip4 = ip4;       // an address that takes another's place takes over its count, so changing places gains nothing
    uint64_t full = (j->full > r->now ? j->full : r->now) + each;
    if (full > r->now + each * r->config.joins_per_minute) return 0;
    j->full = full;
    return 1;
}

// The link that was coming is up: it is the one in use from here on.
static void promote(Conn *c) {
    retire(c);
    c->now = c->coming;
    memset(&c->coming, 0, sizeof c->coming);
    c->heard = c->seated = c->relay->now, c->had_seat = 0;
    c->share = (Bucket){0}, c->says = (Bucket){.left = SAYS_PER_SECOND, .filled = c->relay->now};
    c->relay->creating -= c->now.service == RELAY_CREATE;
    c->relay->stats.connecting--, c->relay->stats.links++, c->relay->stats.joined++;
}

static void settle(Conn *c) {
    if (!c->coming.link) return;
    int state = coop_link_state(c->coming.link);
    // asked again here: the link in use may have opened its room since
    if (state == COOP_LINK_UP && may_replace(c, c->coming.service, c->coming.room)) promote(c);
    else if (state == COOP_LINK_UP) give_up(c);
    else if (state >= COOP_LINK_REFUSED ||
             c->relay->now >= c->coming.opened + (c->coming.called ? CONNECT_MS : SILENT_MS)) {
        // Somebody who guesses at the relay key pays four joins for each guess. Nobody can guess a room id, and a joiner
        // whose link somebody else spoiled should not pay.
        for (int k = 0; state == COOP_LINK_REFUSED && c->coming.service == RELAY_CREATE && k < 3; k++)
            may_join(c->relay, ip_of(c->address));
        give_up(c);
    }
}

// ---- asking for a link

static uint64_t cookie(const Relay *r, uint64_t from, const uint8_t *ask, uint64_t period) {
    uint8_t text[32 + 8 + 8 + 1 + 8 + RELAY_NAME], out[32];
    memcpy(text, r->cookie_key, 32);
    put64(text + 32, from);
    put64(text + 40, period);
    memcpy(text + 48, ask + RELAY_ASK_SERVICE, 9);      // the service and the nonce
    memcpy(text + 57, ask + RELAY_ASK_NAME, RELAY_NAME);
    if (mbedtls_sha256(text, sizeof text, out, 0)) return 0;
    uint64_t v = get64(out);
    return v ? v : 1;
}

// Whether there is a place for one more link that is coming up. Asking for a room's link takes its name, which only the
// invited know; anybody can ask to open one. So those may hold half of the places, and use a third of the work (may_work).
static int may_begin(const Relay *r, unsigned service) {
    unsigned most = r->config.connecting;
    return r->stats.connecting < most && (service != RELAY_CREATE || r->creating < (most + 1) / 2);
}

// Whether the exchange of a link may begin now: it is what costs the server time. If not, nothing is lost: the game
// calls again in half a second.
static int may_work(Relay *r, unsigned service) {
    Bucket *b = &r->begin[service == RELAY_CREATE];
    refill(b, service == RELAY_CREATE ? (r->config.links_per_second + 2) / 3 : r->config.links_per_second, r->now);
    if (b->left <= 0) return 0;
    b->left--;
    return 1;
}

static unsigned connecting_from(const Relay *r, uint32_t ip4) {
    unsigned n = 0;
    for (unsigned b = 0; b < BUCKETS; b++)
        for (const Conn *c = r->bucket[b]; c; c = c->next) n += c->coming.link && ip_of(c->address) == ip4;
    return n;
}

static Room *room_named(const Relay *r, const uint8_t name[RELAY_NAME]) {
    for (unsigned i = 0; i < r->config.rooms; i++)
        if (r->room[i].used && !memcmp(r->room[i].name, name, RELAY_NAME)) return &r->room[i];
    return NULL;
}

static void ask(Relay *r, uint64_t from, const uint8_t *body, size_t size) {
    if (size != RELAY_ASK_SIZE) {
        r->stats.malformed++;
        return;
    }
    uint64_t nonce = get64(body + RELAY_ASK_NONCE), told = get64(body + RELAY_ASK_COOKIE), period = r->now / COOKIE_MS;
    uint64_t good = cookie(r, from, body, period);
    if (!good) return;
    if (told != good && (!period || told != cookie(r, from, body, period - 1))) {
        // Nothing is kept, and the answer is shorter than the question: whoever made up the address gains nothing.
        uint8_t out[RELAY_CHALLENGE_SIZE] = {RELAY_CHALLENGE};
        put64(out + RELAY_NONCE, nonce);
        put64(out + RELAY_CHALLENGE_COOKIE, good);
        say(r, from, out, sizeof out);
        return;
    }
    uint8_t go[RELAY_GO_SIZE] = {RELAY_GO};
    put64(go + RELAY_NONCE, nonce);
    Conn *c = find(r, from);
    if (c && ((c->coming.link && c->coming.nonce == nonce) || (c->now.link && c->now.nonce == nonce))) {
        say(r, from, go, sizeof go);    // the first GO was lost
        return;
    }
    unsigned service = body[RELAY_ASK_SERVICE];
    Room *room = service == RELAY_JOIN ? room_named(r, body + RELAY_ASK_NAME) : NULL;
    int reason = service != RELAY_JOIN && service != RELAY_CREATE ? RELAY_NOT_OFFERED
                 : service == RELAY_JOIN ? (!room || room->ended ? RELAY_NO_ROOM : 0)
                 : !r->config.key ? RELAY_NO_ROOM : 0;
    if (!reason && ((c && (c->coming.link || !may_replace(c, service, room))) || !may_begin(r, service) ||
                    r->stats.links >= r->config.rooms * (COOP_MAX_PEERS + 4u) ||
                    connecting_from(r, ip_of(from)) >= r->config.connecting_per_ip || !may_join(r, ip_of(from))))
        reason = RELAY_BUSY;
    if (reason) {
        say_no(r, from, nonce, (unsigned)reason, NULL);
        return;
    }
    Conn *fresh = NULL;
    if (!c) {
        c = fresh = calloc(1, sizeof *c);
        if (!c) return;
        c->address = from, c->relay = r;
    }
    CoopLinkConfig link = {.self = SELF, .peer = GAME, .generation = (uint16_t)service,
                           .secret = room ? room->secret : r->open_secret, .secret_size = 32,
                           .send = link_out, .random = r->config.random, .context = c};
    CoopLink *l = coop_link_open(&link, r->now);
    if (!l) {
        free(fresh);
        return;
    }
    if (fresh) {
        Conn **b = &r->bucket[bucket_of(r, from)];
        c->next = *b, *b = c;
    }
    c->coming = (Side){.link = l, .service = (uint8_t)service, .nonce = nonce, .opened = r->now, .room = room};
    r->stats.connecting++, r->creating += service == RELAY_CREATE;
    say(r, from, go, sizeof go);
}

// ---- rooms

static uint64_t token(void *context) {
    const Relay *r = context;
    uint64_t v = 0;
    // Without random numbers no token is safe, and a server can't go on: none of its rooms could be trusted.
    if (!r->config.random(&v, sizeof v)) abort();
    return v;
}

int relay_room_open(Relay *r, const char id[RELAY_ROOM_ID], uint64_t creator, uint64_t nonce, unsigned capacity,
                    uint16_t generation, uint64_t now_ms) {
    uint8_t name[RELAY_NAME];
    if (now_ms > r->now) r->now = now_ms;
    if (!id_valid(id) || capacity < 2 || capacity > COOP_MAX_PEERS) return RELAY_NOT_OFFERED;
    if (!relay_room_name(id, name) || room_named(r, name)) return RELAY_NO_SPACE;
    unsigned from_ip = 0;
    Room *room = NULL;
    for (unsigned i = 0; i < r->config.rooms; i++) {
        if (!r->room[i].used) room = room ? room : &r->room[i];
        else if (!r->room[i].ended) from_ip += r->room[i].ip4 == ip_of(creator);
    }
    if (!room || from_ip >= r->config.rooms_per_ip) return RELAY_NO_SPACE;
    // The link has proven a game's address and that it knows the room id, so its seat needs no cookie or confirming.
    CoopHubConfig hub = {.capacity = (uint8_t)capacity, .generation = generation, .datagram_max = RELAY_DATAGRAM,
                         .loss_ms = r->config.loss_ms, .hold_ms = r->config.hold_ms, .creator_address = creator,
                         .creator_nonce = nonce, .send = hub_out, .context = room, .token = token,
                         .token_context = r};
    memset(room, 0, sizeof *room);
    room->relay = r;
    memcpy(room->name, name, sizeof name);
    if (!relay_room_secret(id, room->secret) || !coop_hub_open(&room->hub, &hub, r->now)) return RELAY_NO_SPACE;
    room->used = 1, room->ip4 = ip_of(creator), room->alone = r->now ? r->now : 1;
    room->most = (Bucket){r->config.room_bytes, r->now};
    r->stats.rooms++, r->stats.opened++;
    return 0;
}

static void room_free(Relay *r, Room *room) {
    for (unsigned b = 0; b < BUCKETS; b++)
        for (Conn *c = r->bucket[b]; c; c = c->next) {
            if (c->coming.room == room) give_up(c);
            if (c->now.room == room) retire(c);
        }
    mbedtls_platform_zeroize(room, sizeof *room);
    r->stats.rooms--;
}

static void room_tick(Relay *r, Room *room) {
    if (room->ended) {
        if (r->now >= room->ended + r->config.loss_ms) room_free(r, room);
        return;
    }
    coop_hub_tick(&room->hub, r->now);
    unsigned roster = coop_hub_roster(&room->hub);
    if (roster & (roster - 1)) room->alone = 0;
    else if (!room->alone) room->alone = r->now;
    else if (r->now >= room->alone + r->config.alone_ms) coop_hub_close(&room->hub, COOP_HUB_CLOSED);
    if (room->hub.ended) room->ended = r->now ? r->now : 1;
}

// ---- what comes in through a link

static int has_seat(const Conn *c) {
    for (unsigned i = 0; c->now.room && i < COOP_MAX_PEERS; i++) {
        const CoopHubSeat *s = &c->now.room->hub.seat[i];
        if (s->state == COOP_HUB_SEAT_SEATED && s->address == c->address) return 1;
    }
    return 0;
}

static void open_room(Conn *c, const uint8_t *body, size_t size) {
    Relay *r = c->relay;
    if (size != RELAY_OPEN_SIZE || c->now.service != RELAY_CREATE) {
        r->stats.malformed++;
        return;
    }
    uint64_t nonce = get64(body + RELAY_OPEN_NONCE);
    if (!c->now.room) {
        const char *id = (const char *)body + RELAY_OPEN_ID;
        unsigned generation = body[RELAY_OPEN_GENERATION] | (unsigned)body[RELAY_OPEN_GENERATION + 1] << 8;
        int no = relay_room_open(r, id, c->address, nonce, body[RELAY_OPEN_CAPACITY], (uint16_t)generation, r->now);
        if (no) {
            say_no(r, c->address, nonce, (unsigned)no, c->now.link);
            return;
        }
        uint8_t name[RELAY_NAME];
        relay_room_name(id, name);
        c->now.room = room_named(r, name);
    } else if (c->now.room->hub.config.creator_nonce != nonce) {
        say_no(r, c->address, nonce, RELAY_NO_SPACE, c->now.link);      // one link, one room
        return;
    }
    uint8_t answer[RELAY_OPENED_SIZE] = {RELAY_OPENED}, out[RELAY_DATAGRAM];
    put64(answer + RELAY_NONCE, nonce);
    coop_link_send(c->now.link, out, own(r, answer, sizeof answer, out));
}

static void inside(Conn *c, const uint8_t *message, size_t size) {
    CoopWireHeader h;
    const uint8_t *body;
    size_t body_size;
    c->heard = c->relay->now;
    refill(&c->says, SAYS_PER_SECOND, c->relay->now);
    if (c->says.left <= 0) {
        c->relay->stats.over_budget++;
        return;
    }
    c->says.left--;
    if (!coop_wire_get(message, size, &h, &body, &body_size) || !body_size) c->relay->stats.malformed++;
    else if (h.kind == COOP_WIRE_CONTROL && c->now.room) {
        // One link, one seat: a game that left, or was made to, comes back through a new link, which counts as a join.
        // Otherwise one game could take and leave every seat of its room in turn, and nobody else would get one.
        if (body[0] == COOP_HUB_HELLO && c->had_seat && !has_seat(c)) return;
        coop_hub_receive(&c->now.room->hub, c->address, message, size, c->relay->now);
        c->had_seat |= has_seat(c);
    }
    else if (h.kind == COOP_WIRE_LINK && !h.src && !h.dst && body[0] == RELAY_OPEN) open_room(c, body, body_size);
    else c->relay->stats.malformed++;
}

// Whether every record in it is one that a link takes: whole and not empty, of the exchange when it is open (epoch 0), of
// any kind when it is protected (epoch 1). An open alert can be anybody's and would end a link that is coming up. What
// passes may still be forged; a game whose link was spoiled asks again.
static int records(const uint8_t *p, size_t size) {
    enum { HEADER = 13 };
    while (size) {
        if (size < HEADER) return 0;
        size_t n = HEADER + ((size_t)p[11] << 8 | p[12]);
        unsigned epoch = p[3] << 8 | p[4];
        if (n > size || n == HEADER || epoch > 1 || p[0] < 20 || p[0] > 23 || (!epoch && p[0] != 20 && p[0] != 22)) return 0;
        p += n, size -= n;
    }
    return 1;
}

static void link_in(Conn *c, const uint8_t *record, size_t size) {
    uint8_t message[COOP_LINK_MESSAGE];
    if (!records(record, size)) {
        c->relay->stats.malformed++;
        return;
    }
    size_t n = c->now.link ? coop_link_receive(c->now.link, record, size, c->relay->now, message) : 0;
    if (!n && c->coming.link) {
        const CoopLink *coming = c->coming.link;
        if (!c->coming.begun) {
            // It begins with the game's call (a ClientHello), which costs work from here on.
            if (record[0] != 22 || size < 14 || record[13] != 1) return;
            c->coming.called = 1;
            if (!may_work(c->relay, c->coming.service)) return;
            c->coming.begun = 1;
        }
        n = coop_link_receive(c->coming.link, record, size, c->relay->now, message);
        settle(c);
        if (c->now.link != coming) return;
    }
    if (n) inside(c, message, n);
}

void relay_receive(Relay *r, uint64_t from, const uint8_t *datagram, size_t size, uint64_t now_ms) {
    CoopWireHeader h;
    const uint8_t *body;
    size_t body_size;
    if (now_ms > r->now) r->now = now_ms;
    if (size > RELAY_DATAGRAM || !coop_wire_get(datagram, size, &h, &body, &body_size)) {
        r->stats.malformed++;
        return;
    }
    if (h.kind == COOP_WIRE_CONTROL) {
        r->stats.open_control++;
        return;
    }
    Conn *c = find(r, from);
    if (h.kind == COOP_WIRE_LINK && !h.dst) {
        if (h.src || h.parts != 1 || !body_size) r->stats.malformed++;
        else if (body[0] == RELAY_ASK) ask(r, from, body, body_size);
        else if (body[0] >= 20 && body[0] <= 23 && c) link_in(c, body, body_size);
        else r->stats.strangers++;
        return;
    }
    if (!c || !c->now.link || !c->now.room) {
        r->stats.strangers++;
        return;
    }
    // Every room has an equal part of what the server forwards, and every game an equal part of its room's, which nobody
    // else can use up. More than its part a game gets from what its room, and then the others, leave unused.
    Room *room = c->now.room;
    unsigned roster = coop_hub_roster(&room->hub), members = 0;
    for (unsigned i = 0; i < COOP_MAX_PEERS; i++) members += roster >> i & 1;
    if (!members) members = 1;
    uint32_t part = r->config.all_bytes / r->stats.rooms;
    if (part > r->config.room_bytes) part = r->config.room_bytes;
    if (part < members) part = members;
    refill(&c->share, part / members, r->now);
    refill(&room->most, r->config.room_bytes, r->now);
    refill(&room->share, part, r->now);
    refill(&r->all, r->config.all_bytes, r->now);
    if (c->share.left <= 0 && (room->most.left <= 0 || (room->share.left <= 0 && r->all.left <= 0))) {
        r->stats.over_budget++;
        return;
    }
    r->cost = 0;
    coop_hub_receive(&room->hub, from, datagram, size, r->now);
    room->most.left -= r->cost, r->all.left -= r->cost;
    // What somebody took of the others' leavings is not a debt: a second later its own part is there again.
    spend(&c->share, r->cost, part / members), spend(&room->share, r->cost, part);
}

// ----

void relay_tick(Relay *r, uint64_t now_ms) {
    if (now_ms > r->now) r->now = now_ms;
    for (unsigned i = 0; i < r->config.rooms; i++)
        if (r->room[i].used) room_tick(r, &r->room[i]);
    for (unsigned b = 0; b < BUCKETS; b++)
        for (Conn **at = &r->bucket[b]; *at;) {
            Conn *c = *at;
            if (c->coming.link) coop_link_tick(c->coming.link, r->now);
            settle(c);
            if (c->now.link) {
                coop_link_tick(c->now.link, r->now);
                if (has_seat(c)) c->seated = r->now;
                if (coop_link_state(c->now.link) != COOP_LINK_UP || r->now >= c->seated + SEAT_MS ||
                    r->now >= c->heard + r->config.loss_ms + GRACE_MS)
                    retire(c);
            }
            if (c->now.link || c->coming.link) {
                at = &c->next;
                continue;
            }
            *at = c->next;
            free(c);
        }
}

RelayConfig relay_defaults(void) {
    return (RelayConfig){.rooms = 64, .rooms_per_ip = 4, .connecting = 256, .connecting_per_ip = 4, .links_per_second = 30,
                         .joins_per_minute = 20, .room_bytes = 4000000, .all_bytes = 12000000, .loss_ms = 10000, .hold_ms = 5000,
                         .alone_ms = 2 * 60 * 60 * 1000};
}

Relay *relay_open(const RelayConfig *config, uint64_t now_ms) {
    if (!config->rooms || !config->rooms_per_ip || !config->connecting || !config->connecting_per_ip ||
        !config->links_per_second || !config->joins_per_minute || config->joins_per_minute > 60000 || !config->room_bytes || !config->all_bytes || !config->loss_ms ||
        !config->alone_ms || !config->random || !config->send)
        return NULL;
    Relay *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    r->config = *config;
    r->now = now_ms;
    r->all = (Bucket){config->all_bytes, now_ms};
    r->begin[0].left = r->begin[1].left = config->links_per_second;
    r->room = calloc(config->rooms, sizeof *r->room);
    if (!r->room || !config->random(r->cookie_key, sizeof r->cookie_key) ||
        !config->random(&r->mix, sizeof r->mix) ||
        (config->key && !relay_key_secret(config->key, r->open_secret))) {
        free(r->room);
        free(r);
        return NULL;
    }
    return r;
}

void relay_close(Relay *r) {
    if (!r) return;
    for (unsigned i = 0; i < r->config.rooms; i++) {
        if (!r->room[i].used) continue;
        coop_hub_close(&r->room[i].hub, COOP_HUB_CLOSED);
        r->room[i].ended = 1;
    }
    for (unsigned b = 0; b < BUCKETS; b++)
        while (r->bucket[b]) {
            Conn *c = r->bucket[b];
            give_up(c);
            retire(c);
            r->bucket[b] = c->next;
            free(c);
        }
    free(r->room);
    mbedtls_platform_zeroize(r, sizeof *r);
    free(r);
}

RelayStats relay_stats(const Relay *r) { return r->stats; }
