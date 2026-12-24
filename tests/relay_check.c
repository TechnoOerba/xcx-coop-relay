// src/relay.c with stand-in games on a made-up network: no socket, no clock. Prints one line per check that fails.
#include <stdio.h>
#include <time.h>

#include "game.h"

static int failures, checks;
#define CHECK(x) (checks++, (x) ? (void)0 : (void)(failures++, printf("line %d: %s\n", __LINE__, #x)))

static uint64_t seed = 1;
static uint32_t rnd(void) {
    seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
    return (uint32_t)(seed >> 16);
}
static int fake_random(void *out, size_t n) {
    for (size_t i = 0; i < n; i++) ((uint8_t *)out)[i] = (uint8_t)rnd();
    return 1;
}

typedef struct {
    int up;                     // to the relay
    uint64_t address, at;
    size_t size;
    uint8_t bytes[RELAY_DATAGRAM + 8];
} Packet;

enum { PACKETS = 30000, GAMES = 400 };
static Packet net[PACKETS];
static unsigned count, lost_in_a_hundred, twice_in_a_hundred, late_ms, longest;
static uint64_t now, open_control_out;
static Relay *relay;
static Game *game[GAMES];
static unsigned games;

static void post(int up, uint64_t address, const uint8_t *d, size_t n) {
    if (n > longest) longest = (unsigned)n;
    for (int again = rnd() % 100 < twice_in_a_hundred; again >= 0; again--) {
        if (rnd() % 100 < lost_in_a_hundred || count == PACKETS || n > sizeof net[0].bytes) continue;
        Packet *p = &net[count++];
        p->up = up, p->address = address, p->size = n, p->at = now + 5 + (late_ms ? rnd() % late_ms : 0);
        memcpy(p->bytes, d, n);
    }
}
static void relay_out(void *context, uint64_t to, const uint8_t *d, size_t n) {
    (void)context;
    if (d[2] == COOP_WIRE_CONTROL) open_control_out++;
    post(0, to, d, n);
}
static void game_out(void *context, uint64_t from, const uint8_t *d, size_t n) { (void)context, post(1, from, d, n); }

static void run(unsigned ms) {
    for (uint64_t end = now + ms; now < end;) {
        now += 5;
        unsigned keep = 0, had = count;
        for (unsigned i = 0; i < had; i++) {
            Packet p = net[i];
            if (p.at > now) {
                net[keep++] = p;
                continue;
            }
            if (p.up) relay_receive(relay, p.address, p.bytes, p.size, now);
            else {
                unsigned g = 0;
                while (g < games && (game[g]->address != p.address || game[g]->quiet)) g++;
                if (g < games) g_receive(game[g], p.bytes, p.size, now);
            }
        }
        memmove(net + keep, net + had, (count - had) * sizeof *net);
        count = keep + count - had;
        if (now % 50 == 0) {
            relay_tick(relay, now);
            for (unsigned g = 0; g < games; g++) g_tick(game[g], now);
        }
    }
}

static const char KEY[] = "a key for the tests";
static void begin(const RelayConfig *with) {
    RelayConfig c = with ? *with : relay_defaults();
    if (!with) c.reopen_ms = 60000;
    if (!with) c.joins_per_minute = 1000, c.links_per_second = 1000, c.connecting_per_ip = 100, c.rooms_per_ip = 100;
    if (!c.key) c.key = KEY;
    c.random = fake_random, c.send = relay_out;
    now = 1000000, count = games = longest = 0, lost_in_a_hundred = twice_in_a_hundred = late_ms = 0;
    open_control_out = 0;
    relay = relay_open(&c, now);
    CHECK(relay != NULL);
}
static void done(void) {
    CHECK(longest <= RELAY_DATAGRAM);
    CHECK(open_control_out == 0);
    for (unsigned g = 0; g < games; g++) {
        CHECK(game[g]->got_wrong == 0);
        g_free(game[g]);
        free(game[g]);
    }
    relay_close(relay);
}

static Game *enter(uint32_t ip, uint16_t port, unsigned room, int create) {
    Game *g = calloc(1, sizeof *g);
    g->address = (uint64_t)ip << 16 | port;
    snprintf(g->id, sizeof g->id, "ROOM%012u", room);
    g->id[1] = g->id[2] = '0';  // no O in the alphabet
    g_keys(g->id, 1, g->name, g->secret);       // test_values has the real number of rounds
    g->key = create ? KEY : NULL;
    g->random = fake_random, g->send = game_out;
    game[games++] = g;
    g_start(g, now);
    return g;
}

static int is_hex(const uint8_t *bytes, size_t n, const char *hex) {
    char text[65];
    for (size_t i = 0; i < n; i++) snprintf(text + 2 * i, 3, "%02x", bytes[i]);
    return !strcmp(text, hex);
}

// The values of docs/protocol.md, made by another program: the game's side has to come to the same.
static void test_values(void) {
    uint8_t name[RELAY_NAME], secret[32];
    CHECK(g_keys("0123456789ABCDEF", G_ROUNDS, name, secret));
    CHECK(is_hex(name, 16, "9cda4c490b46e8f543a8669423599eca"));
    CHECK(is_hex(secret, 32, "a51a874106034c82e50a617f025b366b90ba2dd36a5d7d3bab6fa06eb36aaa6b"));
    CHECK(relay_key_secret("a key for the tests", secret) &&
          is_hex(secret, 32, "d3f579055be71a47265ef20932e6c96be49cdaf7fcad4755e933c3ba87f3333b"));
    CHECK(!relay_key_secret("short", secret));
}

static void test_room(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    CHECK(a->state == G_MEMBER && a->self == 1 && a->creator == 1 && a->generation == 7);
    Game *b = enter(2, 100, 1, 0), *c = enter(3, 100, 1, 0), *d = enter(4, 100, 1, 0);
    run(800);
    CHECK(b->state == G_MEMBER && c->state == G_MEMBER && d->state == G_MEMBER);
    CHECK(a->roster == 15 && b->roster == 15 && c->roster == 15 && d->roster == 15);
    CHECK(relay_stats(relay).links == 4 && relay_stats(relay).connecting == 0);
    g_say(a, b->self, 1184), g_say(b, 0, 40);
    run(50);
    CHECK(b->got == 1 && a->got == 1 && c->got == 1 && d->got == 1);
    CHECK(longest == RELAY_DATAGRAM);       // a full datagram went through unchanged
    Game *e = enter(5, 100, 1, 0);          // no seat
    run(800);
    CHECK(e->state == G_OVER && e->reason == 0x200);
    g_leave(c);
    run(300);
    CHECK(a->roster == (15u & ~(1u << (c->self - 1))) && b->roster == a->roster);
    d->quiet = 1;                           // its game crashed
    run(12000);
    CHECK(!(a->roster >> (d->self - 1) & 1));
    CHECK(relay_stats(relay).links == 2);
    g_leave(a);                             // the creator takes the room with it
    run(300);
    CHECK(b->state == G_OVER && (b->reason & 0x100));
    run(12000);
    CHECK(relay_stats(relay).rooms == 1 && relay_stats(relay).links == 0);      // b may open it again
    run(50000);
    CHECK(relay_stats(relay).rooms == 0 && relay_stats(relay).links == 0);
    done();
}

// A joiner's seat waits until the creator says that their pair link is up.
static void test_seats(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(500);
    CHECK(b->state == G_MEMBER);
    // the room id, but another pair secret
    Game *x = enter(3, 100, 1, 0);
    x->other_pair = 1;
    run(500);
    CHECK(x->state == G_OVER && x->reason == (0x100 | COOP_HUB_REFUSED));
    CHECK(a->roster == 3 && b->roster == 3);
    // one that never answers the creator: nobody else can seat it, hears it or reaches it
    Game *deaf = enter(4, 100, 1, 0);
    deaf->deaf = 1;
    a->deaf = 1;
    run(1200);
    CHECK(deaf->state == G_WAITING && deaf->self == 3);
    unsigned seating = a->seating[deaf->self - 1];
    b->seating[deaf->self - 1] = (uint8_t)seating;
    g_seat(b, deaf->self, seating, 1), g_seat(deaf, deaf->self, seating, 1);    // not the creator
    g_seat(a, deaf->self, seating - 1u, 1);         // the one before it in that seat
    a->generation++, g_seat(a, deaf->self, seating, 1), a->generation--;
    g_seat(a, 0, seating, 1), g_seat(a, 5, seating, 1), g_seat(a, 200, seating, 1), g_seat(a, deaf->self, seating, 2);
    g_say(b, deaf->self, 40), g_say(b, 0, 40), g_say(deaf, b->self, 40), g_say(deaf, 0, 40);
    run(300);
    CHECK(a->roster == 3 && b->roster == 3 && deaf->state == G_WAITING && deaf->got == 0 && b->got == 0);
    // another player of the same house waits for it; one from elsewhere doesn't
    a->deaf = 0;
    Game *mate = enter(4, 101, 1, 0), *far = enter(5, 100, 1, 0);
    run(1000);
    CHECK(mate->state == G_HELLO && far->state == G_MEMBER);
    run(9000);
    CHECK(deaf->state == G_OVER && deaf->reason == (0x100 | COOP_HUB_NOT_SEATED));
    CHECK(mate->state == G_MEMBER && a->roster == 15 && b->roster == 15);
    // a seat that waits is given back when its game goes
    g_leave(mate);
    run(6000);
    a->deaf = 1;
    Game *gone = enter(6, 100, 1, 0);
    run(500);
    CHECK(gone->state == G_WAITING);
    g_leave(gone), a->deaf = 0;
    run(100);
    Game *next = enter(7, 100, 1, 0);
    run(500);
    CHECK(next->state == G_MEMBER && next->self == gone->self);
    // or starts again at the same address
    g_leave(next);
    run(6000);
    a->deaf = 1;
    Game *crashed = enter(8, 100, 1, 0);
    run(500);
    CHECK(crashed->state == G_WAITING);
    crashed->quiet = 1, a->deaf = 0;
    Game *back = enter(8, 100, 1, 0);
    run(500);
    CHECK(back->state == G_MEMBER);
    done();
}

// Whoever was put out just before the room ended was not in it.
static void test_kicked_opens_nothing(int crash) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(2050 - now % 50);
    CHECK(b->state == G_MEMBER);
    g_control(a, COOP_HUB_KICK, (uint8_t[]){b->self, a->seating[b->self - 1]}, 2);
    if (crash) a->quiet = 1;
    else g_leave(a);
    run(crash ? 11500 : 300);
    CHECK(relay_stats(relay).rooms == 1);
    Game *evil = enter(3, 100, 1, 0);
    evil->was = b->token, evil->opens = 8;
    run(500);
    CHECK(evil->state == G_OVER && evil->reason == RELAY_NO_ROOM);
    done();
}

// A relay that isn't honest says "seated", but the joiner's link with the creator never came up.
static void test_seated_by_the_relay_alone(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    a->deaf = 1;
    Game *b = enter(2, 100, 1, 0);
    run(500);
    g_seat(a, b->self, a->seating[b->self - 1], 1);
    run(2500);
    CHECK(b->roster == 3 && b->state == G_WAITING);
    done();
}

static Game *reopen(uint32_t ip, uint64_t token, unsigned generation) {
    Game *g = enter(ip, 200, 1, 0);
    g->was = token, g->opens = (uint16_t)generation;
    return g;
}

// As a server is until it is set up otherwise: the room is over when its creator goes, and joiners hear that at once.
static void test_over_for_good(void) {
    RelayConfig config = relay_defaults();
    begin(&config);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(800);
    CHECK(a->roster == 3 && b->state == G_MEMBER);
    g_leave(a);
    run(300);
    Game *late = enter(3, 100, 1, 0), *again = reopen(4, b->token, 8);
    run(500);
    CHECK(late->state == G_OVER && late->reason == RELAY_NO_ROOM);
    CHECK(again->state == G_OVER && again->reason == RELAY_NO_ROOM);
    run(11000);
    CHECK(relay_stats(relay).rooms == 0);
    done();
}

// The creator goes, by itself or without a word, and one who was in the room opens it again.
static void test_open_again(int crash) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0), *c = enter(3, 100, 1, 0), *left = enter(4, 100, 1, 0);
    run(800);
    CHECK(a->roster == 15);
    g_leave(left);
    run(6000);
    Game *kicked = enter(5, 100, 1, 0);
    run(800);
    CHECK(kicked->state == G_MEMBER);
    g_control(a, COOP_HUB_KICK, (uint8_t[]){kicked->self, a->seating[kicked->self - 1]}, 2);
    run(6000);
    a->deaf = 1;
    Game *waited = enter(6, 100, 1, 0);         // it never had the creator's yes
    run(500);
    CHECK(waited->state == G_WAITING && kicked->state == G_OVER);
    Game *early = reopen(7, b->token, 8);
    run(800);
    CHECK(early->state == G_OVER && early->reason == RELAY_NO_SPACE);   // the creator is still there
    if (crash) a->quiet = 1;
    else g_leave(a);
    run(crash ? 11500 : 300);
    CHECK(b->state == G_OVER && c->state == G_OVER && b->reason == (0x100u | (crash ? COOP_HUB_LOST : COOP_HUB_CLOSED)));
    Game *c2 = enter(3, 200, 1, 0);             // it only joins, and waits for whoever opens the room
    const uint64_t others[] = {left->token, kicked->token, waited->token, a->token, 12345, 0};
    for (unsigned i = 0; i < 6; i++) {
        Game *evil = reopen(20 + i, others[i] ? others[i] : 1, 8);
        run(500);
        CHECK(evil->state == G_OVER && evil->reason == RELAY_NOT_OFFERED);
    }
    Game *same = reopen(30, b->token, 7), *holder = enter(31, 100, 1, 1);
    run(500);
    CHECK(same->state == G_OVER && same->reason == RELAY_NOT_OFFERED);  // the generation before
    CHECK(holder->state == G_OVER && holder->reason == RELAY_NO_SPACE); // the relay key doesn't help here
    CHECK(c2->state == G_HELLO && relay_stats(relay).rooms == 1);
    run(27000);                                 // its game may take its time, and the others keep their links meanwhile
    CHECK(c2->state == G_HELLO);
    Game *b2 = reopen(2, b->token, 8);
    run(1200);
    CHECK(b2->state == G_MEMBER && b2->self == 1 && b2->generation == 8);
    CHECK(c2->state == G_MEMBER && c2->generation == 8 && b2->roster == 3 && c2->roster == 3);
    Game *second = reopen(8, c->token, 9);
    run(500);
    CHECK(second->state == G_OVER && second->reason == RELAY_NO_SPACE);
    Game *friend = enter(9, 100, 1, 0);         // the invite is still good
    run(500);
    CHECK(friend->state == G_MEMBER);
    // once more, over the links they have
    g_leave(b2);
    run(200);
    c2->was = c2->token, c2->opens = 9, c2->nonce++, c2->state = G_OPENING, c2->said = 0;
    friend->state = G_HELLO, friend->heard_creator = 0, friend->nonce++, friend->said = 0;
    run(1200);
    CHECK(c2->state == G_MEMBER && c2->self == 1 && c2->generation == 9);
    CHECK(friend->state == G_MEMBER && friend->generation == 9 && c2->roster == 3);
    // and nobody opens it: whoever waits is told
    g_leave(c2);
    run(55000);
    Game *vain = enter(10, 100, 1, 0);
    run(1000);
    CHECK(vain->state == G_HELLO);
    run(5000);
    CHECK(vain->state == G_OVER && vain->reason == RELAY_NO_ROOM && relay_stats(relay).rooms == 0);
    done();
}

// Rooms count for whoever opened them last.
static void test_open_again_counts(void) {
    RelayConfig c = relay_defaults();
    c.rooms_per_ip = 1, c.joins_per_minute = 1000, c.reopen_ms = 60000;
    begin(&c);
    Game *a = enter(1, 100, 1, 1), *own = enter(3, 100, 2, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(500);
    CHECK(b->state == G_MEMBER && own->state == G_MEMBER);
    g_leave(a);
    run(300);
    Game *full = reopen(3, b->token, 8);        // from an address that has its room
    run(500);
    CHECK(full->state == G_OVER && full->reason == RELAY_NO_SPACE);
    Game *b2 = reopen(2, b->token, 8);
    run(500);
    CHECK(b2->state == G_MEMBER);
    Game *a2 = enter(1, 200, 3, 1), *b3 = enter(2, 300, 4, 1);
    run(500);
    CHECK(a2->state == G_MEMBER && b3->state == G_OVER && b3->reason == RELAY_NO_SPACE);
    done();
}

static void test_open_again_on_a_bad_line(void) {
    unsigned in = 0;
    for (unsigned i = 0; i < 20; i++) {
        begin(NULL);
        seed = 100 + i;
        Game *a = enter(1, 100, 1, 1);
        run(500);
        Game *b = enter(2, 100, 1, 0), *c = enter(3, 100, 1, 0);
        run(800);
        CHECK(b->state == G_MEMBER && c->state == G_MEMBER);
        g_leave(a);
        run(300);
        lost_in_a_hundred = 10, twice_in_a_hundred = 10, late_ms = 80;
        Game *c2 = enter(3, 200, 1, 0), *b2 = reopen(2, b->token, 8);
        run(9000);
        in += b2->state == G_MEMBER && c2->state == G_MEMBER && b2->roster == 3;
        CHECK(relay_stats(relay).opened == 2 || b2->state != G_MEMBER);
        done();
    }
    CHECK(in >= 18);
    printf("  opened again at 10%% lost: %u of 20\n", in);
}

static void test_who_gets_in(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *none = enter(2, 100, 2, 0), *wrong = enter(3, 100, 1, 0);
    wrong->wrong_secret = 1;                // it knows the name, not the id
    run(3000);
    CHECK(none->state == G_OVER && none->reason == RELAY_NO_ROOM);
    CHECK(wrong->state == G_OVER && wrong->reason == (0x300 | COOP_LINK_REFUSED));
    Game *thief = enter(4, 100, 3, 1);
    thief->wrong_secret = 1;                // it doesn't know the relay key
    Game *same = enter(5, 100, 1, 1);       // a room id that is taken
    run(3000);
    CHECK(thief->state == G_OVER && thief->reason == (0x300 | COOP_LINK_REFUSED));
    CHECK(same->state == G_OVER && same->reason == RELAY_NO_SPACE);
    CHECK(a->state == G_MEMBER && a->roster == 1 && relay_stats(relay).rooms == 1);
    done();
}

// What somebody who sees every datagram, but not the room id, can do with them.
static void test_path(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1), *b;
    run(500);
    b = enter(2, 100, 1, 0);
    run(800);
    CHECK(b->state == G_MEMBER);
    // the END and KICK of a member, said openly from its address with its real token
    uint8_t body[COOP_HUB_KICK_SIZE] = {COOP_HUB_END}, out[RELAY_DATAGRAM];
    g_put64(body + 1, b->token), body[9] = COOP_HUB_LEFT;
    relay_receive(relay, b->address, out, g_frame(b, COOP_WIRE_CONTROL, b->self, 0, b->generation, body, 10, out), now);
    body[0] = COOP_HUB_KICK, body[9] = b->self, body[10] = 1;
    g_put64(body + 1, a->token);
    relay_receive(relay, a->address, out, g_frame(a, COOP_WIRE_CONTROL, a->self, 0, a->generation, body, 11, out), now);
    CHECK(relay_stats(relay).open_control == 2);
    // a new link from a member's address that never comes up doesn't touch the one in use
    Game ghost = {.address = b->address, .random = fake_random, .send = game_out};
    memcpy(ghost.name, b->name, sizeof ghost.name);
    ghost.random(&ghost.nonce, 8);
    g_ask(&ghost);
    run(5);                                 // the answer is on its way: this one can read it
    for (unsigned i = 0; i < count; i++) {
        const uint8_t *p = net[i].bytes + COOP_WIRE_HEADER;
        if (!net[i].up && net[i].address == b->address && p[0] == RELAY_CHALLENGE) ghost.cookie = g_get64(p + 9);
    }
    CHECK(ghost.cookie != 0);
    g_ask(&ghost);
    run(300);
    CHECK(relay_stats(relay).connecting == 1);
    g_say(a, b->self, 40);
    run(15000);
    CHECK(relay_stats(relay).connecting == 0 && relay_stats(relay).links == 2);
    CHECK(b->state == G_MEMBER && a->state == G_MEMBER && a->roster == 3 && b->got == 1);
    // everything a member ever sent, again: recorded control messages do nothing
    g_leave(b);
    static Packet copy[64];
    unsigned n = 0;
    for (unsigned i = 0; i < count && n < 64; i++) if (net[i].up) copy[n++] = net[i];
    b->quiet = 1;
    run(6000);
    Game *again = enter(2, 100, 1, 0);      // the same address, a new game
    run(1000);
    CHECK(again->state == G_MEMBER && a->roster == 3 && n >= 1);
    for (unsigned i = 0; i < n; i++) relay_receive(relay, copy[i].address, copy[i].bytes, copy[i].size, now);
    run(1000);
    CHECK(again->state == G_MEMBER && a->roster == 3);
    done();
}

// Somebody on a member's path who holds the relay key, another room's id, or both: whole links from its address.
static void test_replacing(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1), *other = enter(9, 100, 2, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(800);
    CHECK(b->state == G_MEMBER && other->state == G_MEMBER);
    Game *victims[2] = {a, b};
    for (int i = 0; i < 2; i++)
        for (int create = 0; create < 2; create++) {
            Game *v = victims[i], *evil;
            v->quiet = 1;                   // the answers go to the other one
            evil = enter((uint32_t)(v->address >> 16), 100, create ? 5u : 2u, create);
            run(2000);
            CHECK(evil->state == G_OVER && evil->reason == RELAY_BUSY);
            evil->quiet = 1, v->quiet = 0;
            run(1500);
            CHECK(a->state == G_MEMBER && b->state == G_MEMBER && a->roster == 3 && b->roster == 3);
        }
    // a link that began before its address had a room, and comes up after
    Game *c = enter(7, 100, 6, 1);
    c->hold = 1;
    while (c->state != G_OPENING) run(5);
    Game *late = enter(7, 100, 2, 0);
    c->quiet = 1;
    for (int i = 0; i < 400 && !late->link; i++) run(5);
    CHECK(late->link != NULL);
    late->quiet = 1, c->quiet = c->hold = 0;
    while (c->state == G_OPENING) run(5);
    CHECK(relay_stats(relay).rooms == 3 && relay_stats(relay).connecting == 1);
    c->quiet = 1, late->quiet = 0;
    run(1500);
    late->quiet = 1, c->quiet = 0;
    run(1500);
    CHECK(c->state == G_MEMBER && relay_stats(relay).rooms == 3);
    done();
}

static void test_seatless(void) {           // links that ask for nothing don't stay
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *idle = enter(2, 100, 1, 0);
    idle->hold = 1;
    while (idle->state != G_HELLO) run(5);
    for (int i = 0; i < 24; i++) {
        idle->state = G_MEMBER, idle->alive = now;      // it says things, but no HELLO
        g_control(idle, COOP_HUB_KICK, NULL, 0);
        run(500);
    }
    CHECK(relay_stats(relay).links == 1 && a->state == G_MEMBER);
    done();
}

static void test_restart(void) {            // a game that crashed comes back at the same address at once
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(800);
    b->quiet = 1;
    Game *b2 = enter(2, 100, 1, 0);
    run(1000);
    CHECK(b2->state == G_MEMBER && relay_stats(relay).links == 2);
    CHECK(a->roster == (1u | 1u << (b2->self - 1)));
    done();
}

static void test_no_answer_to_made_up_addresses(void) {
    begin(NULL);
    enter(1, 100, 1, 1);
    run(500);
    uint64_t in = 0, out = 0;
    unsigned links = relay_stats(relay).connecting;
    for (unsigned i = 0; i < 5000; i++) {   // ASKs from addresses nobody has, with guessed cookies
        Game g = {.address = (uint64_t)(rnd() | 1) << 16 | 5, .nonce = i, .cookie = rnd(), .random = fake_random,
                  .send = game_out};
        g_keys("R00M000000000001", 1, g.name, g.secret);
        unsigned had = count;
        g_ask(&g);
        in += net[had].size;
        relay_receive(relay, g.address, net[had].bytes, net[had].size, now);
        for (unsigned k = had + 1; k < count; k++) out += net[k].size;
        count = had;
    }
    CHECK(out && out < in);
    CHECK(relay_stats(relay).connecting == links);
    done();
}

static void test_limits(void) {
    RelayConfig c = relay_defaults();
    c.rooms = 3, c.rooms_per_ip = 2, c.connecting_per_ip = 2, c.joins_per_minute = 6, c.room_bytes = 100000;
    c.alone_ms = 60000;
    begin(&c);
    Game *g[3];
    for (unsigned i = 0; i < 3; i++) g[i] = enter(1, (uint16_t)(100 + i), i, 1), run(400);
    CHECK(g[0]->state == G_MEMBER && g[1]->state == G_MEMBER);
    CHECK(g[2]->state == G_OVER && g[2]->reason == RELAY_NO_SPACE);         // two per address
    Game *x = enter(2, 100, 10, 1), *y;
    run(400);
    y = enter(3, 100, 11, 1);
    run(400);
    CHECK(x->state == G_MEMBER && y->state == G_OVER && y->reason == RELAY_NO_SPACE);   // three in all
    unsigned in = 0, busy = 0;
    Game *many[10];
    for (unsigned i = 0; i < 10; i++) many[i] = enter(4, (uint16_t)(100 + i), 99, 0);
    run(300);                               // no such room: cheap, and not counted as a join
    for (unsigned i = 0; i < 10; i++) CHECK(many[i]->reason == RELAY_NO_ROOM);
    for (unsigned i = 0; i < 10; i++) many[i] = enter(5, (uint16_t)(100 + i), 0, 0), many[i]->wrong_secret = 1, run(600);
    for (unsigned i = 0; i < 10; i++) busy += many[i]->reason == RELAY_BUSY, in += many[i]->reason >= 0x300;
    CHECK(in == 6 && busy == 4);            // six at once from one address, then one per ten seconds
    run(31000);
    Game *late = enter(5, 200, 0, 0);
    run(500);
    CHECK(late->state == G_MEMBER);
    // a room's budget: 100 kB a second, and its keep-alive never suffers
    unsigned had = late->got;
    for (unsigned t = 0; t < 200; t++) {
        for (unsigned k = 0; k < 10; k++) g_say(g[0], late->self, 1000);
        run(50);
    }
    unsigned per_second = (late->got - had) / 10;
    CHECK(per_second > 80 && per_second < 125);
    CHECK(relay_stats(relay).over_budget > 800 && late->state == G_MEMBER && g[0]->state == G_MEMBER);
    CHECK(x->state == G_MEMBER);
    run(60000);                             // rooms whose creator is alone are closed; the other stays
    CHECK(x->state == G_OVER && g[1]->state == G_OVER && g[0]->state == G_MEMBER);
    done();
}

static void test_many(unsigned lost, unsigned twice, unsigned late, uint64_t with) {
    begin(NULL);
    seed = with;
    lost_in_a_hundred = lost, twice_in_a_hundred = twice, late_ms = late;
    enum { ROOMS = 40 };
    Game *g[ROOMS][4];
    for (unsigned r = 0; r < ROOMS; r++) {
        g[r][0] = enter(10 + r, 1, r, 1);
        if (r % 8 == 7) run(300);           // no more links at once than a server allows
    }
    run(lost ? 8000 : 1000);
    for (unsigned p = 1; p < 4; p++)
        for (unsigned r = 0; r < ROOMS; r++) {
            g[r][p] = enter(10 + r, (uint16_t)(1 + p), r, 0);
            if (r % 8 == 7) run(lost ? 3000 : 300);
        }
    run(lost ? 12000 : 1000);
    unsigned in = 0, whole = 0;
    for (unsigned r = 0; r < ROOMS; r++)
        for (unsigned p = 0; p < 4; p++) in += g[r][p]->state == G_MEMBER, whole += g[r][p]->roster == 15;
    // with a fifth of everything lost a link may break and its game has to ask again, which the stand-in doesn't
    CHECK(lost ? in >= ROOMS * 4 * 9 / 10 : in == ROOMS * 4 && whole == ROOMS * 4);
    for (unsigned r = 0; r < ROOMS; r++)
        for (unsigned p = 0; p < 4; p++)
            if (g[r][p]->state == G_MEMBER)
                for (unsigned k = 0; k < 5; k++) g_say(g[r][p], 0, 200);
    run(500);
    uint64_t got = 0;
    for (unsigned r = 0; r < ROOMS; r++)
        for (unsigned p = 0; p < 4; p++) got += g[r][p]->got;       // got_wrong, in done(): never from another room
    CHECK(lost ? got > 1000 : got == ROOMS * 4 * 3 * 5);
    printf("  %u%% lost: %u of %u games in, %llu datagrams\n", lost, in, ROOMS * 4, (unsigned long long)got);
    done();
}

static void test_noise(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(800);
    for (unsigned i = 0; i < 60000; i++) {
        uint8_t d[RELAY_DATAGRAM + 8];
        size_t n = rnd() % (i % 10 ? 80 : sizeof d);
        fake_random(d, n);
        CoopWireHeader h = {.version = COOP_WIRE_VERSION, .kind = (uint8_t)(1 + rnd() % 4), .src = rnd() % 5, .parts = 1,
                            .dst = rnd() % 5, .generation = rnd() % 2 ? 7 : 0};
        if (n >= COOP_WIRE_HEADER && i % 3) coop_wire_put(&h, d);
        if (n > COOP_WIRE_HEADER && i % 2) d[COOP_WIRE_HEADER] = (uint8_t)(rnd() % 26);
        relay_receive(relay, i % 4 ? b->address : (uint64_t)rnd() << 16 | 9, d, n, now);
        if (i % 200 == 0) count = 0, relay_tick(relay, now);
    }
    b->got_wrong = a->got_wrong = 0;        // the noise with a member's address is forwarded, as on dtls
    count = 0;
    run(5000);
    CHECK(a->state == G_MEMBER && b->state == G_MEMBER && a->roster == 3);
    a->got_wrong = b->got_wrong = 0;
    done();
}

static void test_all_rooms_budget(void) {   // two rooms that each stay in their own share, over the server's
    RelayConfig c = relay_defaults();
    c.room_bytes = 100000, c.all_bytes = 120000;
    begin(&c);
    Game *g[2][2];
    for (unsigned r = 0; r < 2; r++) g[r][0] = enter(1 + r, 1, r, 1);
    run(500);
    for (unsigned r = 0; r < 2; r++) g[r][1] = enter(1 + r, 2, r, 0);
    run(800);
    for (unsigned t = 0; t < 200; t++) {
        for (unsigned k = 0; k < 4; k++) g_say(g[0][0], 2, 1000), g_say(g[1][0], 2, 1000);
        run(50);
    }
    unsigned per_second = (g[0][1]->got + g[1][1]->got) / 10;
    CHECK(per_second > 100 && per_second < 140);
    CHECK(g[0][1]->got > 300 && g[1][1]->got > 300);        // neither room is starved
    done();
}

static void test_joining_can_not_be_blocked(void) {     // forty addresses that ask to open rooms and then say nothing
    RelayConfig c = relay_defaults();
    c.connecting = 32;
    begin(&c);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    static Game silent[160];
    unsigned in = 0, tried = 0, most = 0;
    for (unsigned t = 0; t < 100; t++) {
        for (unsigned k = 0; k < 160; k++) {
            Game *s = &silent[k];
            *s = (Game){.address = (uint64_t)(1000 + k / 4) << 16 | k, .random = fake_random, .send = game_out, .key = KEY};
            s->nonce = t / 4 * 1000 + k + 1;
            uint8_t body[RELAY_ASK_SIZE] = {RELAY_ASK, RELAY_CREATE}, out[RELAY_DATAGRAM];
            g_put64(body + RELAY_ASK_NONCE, s->nonce);
            relay_receive(relay, s->address, out, g_frame(s, COOP_WIRE_LINK, 0, 0, 0, body, sizeof body, out), now);
            g_put64(body + RELAY_ASK_COOKIE, g_get64(net[count - 1].bytes + COOP_WIRE_HEADER + RELAY_CHALLENGE_COOKIE));
            relay_receive(relay, s->address, out, g_frame(s, COOP_WIRE_LINK, 0, 0, 0, body, sizeof body, out), now);
        }
        if (relay_stats(relay).connecting > most) most = relay_stats(relay).connecting;
        if (t % 20 == 10) {
            Game *b = enter(2 + t, 100, 1, 0);
            run(500);
            tried++, in += b->state == G_MEMBER;
            if (b->state == G_MEMBER) g_leave(b);
        } else run(250);
    }
    CHECK(most == 16);
    CHECK(in == tried && a->state == G_MEMBER);
    run(12000);
    CHECK(relay_stats(relay).connecting == 0);
    done();
}

// Asks to open a room, twice as a game would, and says nothing after. 1 when the relay answered GO.
static int ask_only(uint64_t address, uint64_t nonce) {
    Game s = {.address = address};
    uint8_t body[RELAY_ASK_SIZE] = {RELAY_ASK, RELAY_CREATE}, out[RELAY_DATAGRAM];
    g_put64(body + RELAY_ASK_NONCE, nonce);
    count = 0;
    relay_receive(relay, address, out, g_frame(&s, COOP_WIRE_LINK, 0, 0, 0, body, sizeof body, out), now);
    g_put64(body + RELAY_ASK_COOKIE, g_get64(net[0].bytes + COOP_WIRE_HEADER + RELAY_CHALLENGE_COOKIE));
    count = 0;
    relay_receive(relay, address, out, g_frame(&s, COOP_WIRE_LINK, 0, 0, 0, body, sizeof body, out), now);
    return count && net[0].bytes[COOP_WIRE_HEADER] == RELAY_GO;
}

static void test_links_a_second(void) {
    RelayConfig c = relay_defaults();
    c.links_per_second = 9;
    begin(&c);
    CHECK(ask_only(99ull << 16 | 1, 1));
    run(2900);
    CHECK(relay_stats(relay).connecting == 1);
    // a record that doesn't call keeps nothing
    uint8_t other[14] = {22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 2}, out[RELAY_DATAGRAM];
    Game s = {0};
    relay_receive(relay, 99ull << 16 | 1, out, g_frame(&s, COOP_WIRE_LINK, 0, 0, 0, other, sizeof other, out), now);
    CHECK(relay_stats(relay).connecting == 1);
    run(300);
    CHECK(relay_stats(relay).connecting == 0);      // it was silent for 3 seconds
    for (unsigned i = 0; i < 20; i++) enter(100 + i, 1, i, 1);
    run(200);
    CHECK(relay_stats(relay).joined >= 2 && relay_stats(relay).joined <= 4);    // three a second open rooms,
    run(3800);
    CHECK(relay_stats(relay).joined >= 9 && relay_stats(relay).joined <= 16);   // and those that wait get their turn
    done();
}

// Room 0 or its first player has used what others left for a while; then others want everything. Its own part must be
// there at once. What it sends comes last in every step, when the others have spent all there is.
static void test_no_debt(int same_room) {
    RelayConfig c = relay_defaults();
    c.room_bytes = same_room ? 400000 : 4000000, c.all_bytes = 4000000;
    c.rooms_per_ip = 100, c.connecting_per_ip = 100, c.joins_per_minute = 1000, c.links_per_second = 1000;
    begin(&c);
    enum { ROOMS = 10 };
    Game *g[ROOMS][3];
    for (unsigned p = 0; p < 3; p++) {
        for (unsigned r = 0; r < ROOMS; r++) g[r][p] = enter(1 + r, (uint16_t)(1 + p), r, !p);
        run(800);
    }
    for (unsigned t = 0; t < 200; t++) {
        for (unsigned k = 0; k < (same_room ? 15u : 80u); k++) g_say(g[0][0], 2, 1000);
        run(50);
    }
    run(1000);
    unsigned had = g[0][1]->from[1];
    for (unsigned t = 0; t < 100; t++) {
        if (same_room) for (unsigned k = 0; k < 60; k++) g_say(g[0][2], 2, 1000);
        else for (unsigned r = 1; r < 5; r++) for (unsigned k = 0; k < 80; k++) g_say(g[r][0], 0, 1000);
        // in one room 86 kB a second, less than the game's part; else 212, more than that but less than the room's
        for (unsigned k = 0; k < (same_room ? 4u : 10u); k++) g_say(g[0][0], 2, 1000);
        run(50);
    }
    CHECK(g[0][1]->from[1] - had >= (same_room ? 380u : 950u));     // of 400 and 1,000
    done();
}

static void test_smallest_settings(void) {          // parts that come to nothing
    RelayConfig c = relay_defaults();
    c.room_bytes = c.all_bytes = 1;
    begin(&c);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    enter(2, 100, 1, 0);
    run(800);
    for (unsigned i = 0; i < 100; i++) g_say(a, 0, 100), run(50);
    CHECK(a->state == G_MEMBER);
    done();
}

static void test_tiny_and_greedy(void) {
    RelayConfig c = relay_defaults();
    c.room_bytes = 300000, c.all_bytes = 600000;
    begin(&c);
    Game *g[4][4];
    for (unsigned r = 0; r < 4; r++) g[r][0] = enter(1 + r, 1, r, 1);
    run(500);
    for (unsigned p = 1; p < 4; p++) {
        for (unsigned r = 0; r < 4; r++) g[r][p] = enter(10 * p + r, 1, r, 0);
        run(800);
    }
    for (unsigned r = 0; r < 4; r++) CHECK(g[r][0]->roster == 15);
    uint64_t had = relay_stats(relay).forwarded;
    for (unsigned t = 0; t < 100; t++) {        // one game, as many of the smallest to everyone as it can
        for (unsigned k = 0; k < 100; k++) g_say(g[0][0], 0, 17);
        run(50);
    }
    unsigned per_second = (unsigned)((relay_stats(relay).forwarded - had) / 5);
    CHECK(per_second > 700 && per_second < 1400);       // 300 kB a second is 1,000 of them, whatever their size
    run(2000);
    unsigned quiet = g[3][1]->got, mate = g[0][2]->from[2];
    for (unsigned t = 0; t < 200; t++) {        // three rooms ask for all they can get; in the first, one game does
        for (unsigned r = 0; r < 3; r++)
            for (unsigned k = 0; k < 20; k++) g_say(g[r][0], 0, 1000);
        g_say(g[0][1], 3, 400);                 // a modest one beside it
        // and a room whose one talking game needs more than its own part, but not more than the room's
        for (unsigned k = 0; k < 10; k++) g_say(g[3][0], 2, 400);
        run(50);
    }
    CHECK(g[3][1]->got - quiet == 2000);
    CHECK(g[0][2]->from[2] - mate == 200);
    CHECK(relay_stats(relay).over_budget > 5000);
    done();
}

static void test_control_flood(void) {
    begin(NULL);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(800);
    unsigned had = count;
    for (unsigned i = 0; i < 2000; i++) g_control(b, COOP_HUB_ALIVE, NULL, 0);
    run(5);
    unsigned answers = 0;
    for (unsigned i = 0; i < count; i++) answers += !net[i].up && net[i].address == b->address;
    CHECK(had < 50 && answers > 10 && answers <= 45);
    run(3000);
    CHECK(b->state == G_MEMBER && a->roster == 3);
    for (unsigned i = 0; i < 6; i++) {          // takes and leaves one seat after the other
        g_control(b, COOP_HUB_END, (uint8_t[]){COOP_HUB_LEFT}, 1);
        b->state = G_HELLO, b->nonce++;
        g_hello(b);
        run(300);
    }
    CHECK(b->state != G_MEMBER);
    b->state = G_OVER;
    Game *c = enter(3, 100, 1, 0), *d = enter(4, 100, 1, 0);
    run(1000);
    CHECK(c->state == G_MEMBER && d->state == G_MEMBER);
    done();
}

static void test_forged_alerts(void) {          // from a joiner's address, while its link comes up
    RelayConfig c = relay_defaults();
    begin(&c);
    enter(1, 100, 1, 1);
    run(500);
    for (unsigned i = 0; i < 9; i++) {
        Game *b = enter(2, (uint16_t)(100 + i), 1, 0);
        while (b->state == G_ASKING) run(5);
        for (unsigned k = 0; k < 12; k++) {
            // an open alert; one behind another record; an empty one of an epoch there is not
            static const uint8_t bad[3][29] = {{21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 99, 0, 2, 2, 40},
                {23, 254, 253, 0, 1, 0, 0, 0, 0, 0, 98, 0, 1, 0, 21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 97, 0, 2, 2, 40},
                {22, 254, 253, 0, 5, 0, 0, 0, 0, 0, 96, 0, 0}};
            uint8_t out[RELAY_DATAGRAM];
            size_t n = i % 3 == 0 ? 15 : i % 3 == 1 ? 29 : 13;
            relay_receive(relay, b->address, out, g_frame(b, COOP_WIRE_LINK, 0, 0, 0, bad[i % 3], n, out), now);
            run(5);
        }
        run(500);
        CHECK(b->state == G_MEMBER);
        if (b->state == G_MEMBER) g_leave(b);
        run(9000);
    }
    done();
}

static void test_many_guess_together(void) {    // the count of joins holds with more addresses than places for them
    RelayConfig c = relay_defaults();
    c.links_per_second = 60000, c.connecting = 60000, c.joins_per_minute = 2;
    begin(&c);
    unsigned begun = 0;
    for (unsigned turn = 0; turn < 3; turn++)
        for (unsigned ip = 1; ip <= 6000; ip++)
            begun += (unsigned)ask_only((uint64_t)(ip * 7919u) << 16 | (turn + 1), 0);
    CHECK(begun > 6000 && begun <= 2 * 4096);
    count = 0;
    done();
}

static double seconds(void) {
    struct timespec t;
    timespec_get(&t, TIME_UTC);
    return (double)t.tv_sec + t.tv_nsec / 1e9;
}

static void measure(void) {
    RelayConfig c = relay_defaults();
    c.room_bytes = c.all_bytes = 4000000000u;
    begin(&c);
    Game *a = enter(1, 100, 1, 1);
    run(500);
    Game *b = enter(2, 100, 1, 0);
    run(800);
    uint8_t d[RELAY_DATAGRAM] = {0};
    size_t n = g_frame(a, COOP_WIRE_LINK, a->self, b->self, 7, d, 1000, d);
    uint64_t had = relay_stats(relay).forwarded;
    double t = seconds();
    for (unsigned i = 0; i < 1000000; i++) count = 0, relay_receive(relay, a->address, d, n, now);
    CHECK(relay_stats(relay).forwarded - had == 1000000);
    printf("  forwarding: %.2f us a datagram\n", seconds() - t);
    count = 0;
    done();
    begin(NULL);
    enter(1, 100, 1, 1);
    run(500);
    t = seconds();
    for (unsigned i = 0; i < 40; i++) enter(2 + i, 1, 1, 0)->wrong_secret = 1, run(100);
    printf("  a join: about %.1f ms, both ends\n", (seconds() - t) * 1000 / 40);
    done();
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "measure")) {
        measure();
        return failures != 0;
    }
    test_values();
    test_room();
    test_seats();
    test_seated_by_the_relay_alone();
    test_kicked_opens_nothing(0);
    test_kicked_opens_nothing(1);
    test_over_for_good();
    test_open_again(0);
    test_open_again(1);
    test_open_again_counts();
    test_open_again_on_a_bad_line();
    test_who_gets_in();
    test_path();
    test_replacing();
    test_seatless();
    test_restart();
    test_no_answer_to_made_up_addresses();
    test_limits();
    test_many(0, 0, 0, 3);
    test_many(5, 5, 80, 4);
    test_many(20, 10, 80, 5);
    test_all_rooms_budget();
    test_joining_can_not_be_blocked();
    test_links_a_second();
    test_no_debt(0);
    test_no_debt(1);
    test_smallest_settings();
    test_tiny_and_greedy();
    test_control_flood();
    test_forged_alerts();
    test_many_guess_together();
    test_noise();
    printf("%d checks, %d failed\n", checks, failures);
    return failures != 0;
}
