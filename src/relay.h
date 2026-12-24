// The co-op relay: the hubs of many rooms, for games that can't reach each other directly (docs/protocol.md). It is
// handed each datagram with the address it came from and the time, and answers through one send function. Nothing here
// opens a socket, starts a thread or reads a clock. Everything runs on one thread.
#ifndef RELAY_H
#define RELAY_H

#include <stddef.h>
#include <stdint.h>

#include "coop_hub.h"
#include "coop_link.h"

enum {
    RELAY_DATAGRAM = 1200,      // the longest datagram taken or sent, as in the game's transport
    RELAY_NAME = 16,            // bytes of a room's name
    RELAY_SECRET = 32,          // and of the secret of its links
    RELAY_KEY_MIN = 8,          // characters of a relay key
    RELAY_KEY_MAX = 64,
};

// The first byte after the header of the relay's own datagrams; DTLS records begin with 20 to 23.
enum { RELAY_ASK = 1, RELAY_CHALLENGE, RELAY_GO, RELAY_NO, RELAY_OPEN, RELAY_OPENED, RELAY_SEAT, RELAY_REOPEN };

enum { RELAY_JOIN = 1, RELAY_CREATE = 2 };      // what a game asks for; also the generation of its link

enum { RELAY_NO_ROOM = 1, RELAY_BUSY, RELAY_NO_SPACE, RELAY_NOT_OFFERED };

// Where the fields are and the messages' lengths, without the header. Numbers are little-endian.
enum {
    RELAY_NONCE = 1,            // 8 bytes, in all the relay's answers
    RELAY_ASK_SERVICE = 1, RELAY_ASK_NONCE = 2, RELAY_ASK_COOKIE = 10, RELAY_ASK_NAME = 18, RELAY_ASK_SIZE = 34,
    RELAY_CHALLENGE_COOKIE = 9, RELAY_CHALLENGE_SIZE = 17,
    RELAY_GO_SIZE = 9, RELAY_OPENED_SIZE = 9,
    RELAY_NO_REASON = 9, RELAY_NO_SIZE = 10,
    RELAY_OPEN_CAPACITY = 1, RELAY_OPEN_GENERATION = 2, RELAY_OPEN_NONCE = 4, RELAY_OPEN_NAME = 12,
    RELAY_OPEN_SECRET = 28, RELAY_OPEN_SIZE = 60,
    RELAY_SEAT_PEER = 1, RELAY_SEAT_SEATING = 2, RELAY_SEAT_GENERATION = 3, RELAY_SEAT_YES = 5, RELAY_SEAT_SIZE = 6,
    RELAY_REOPEN_CAPACITY = 1, RELAY_REOPEN_GENERATION = 2, RELAY_REOPEN_NONCE = 4, RELAY_REOPEN_TOKEN = 12,
    RELAY_REOPEN_SIZE = 20,
};

typedef struct {
    unsigned rooms;             // at most this many at once
    unsigned rooms_per_ip;      // opened from one network address
    unsigned connecting;        // links that are coming up, in all
    unsigned connecting_per_ip;
    unsigned links_per_second;  // begun, in all: each costs some milliseconds of the one thread. Beside them a third as
                                // many to open rooms
    unsigned joins_per_minute;  // links begun from one network address, with as many at once
    uint32_t room_bytes;        // forwarded per second in one room. A datagram costs 60 more than its size, at least 300
    uint32_t all_bytes;         // the same, all rooms together
    uint32_t loss_ms;           // a game silent this long has left
    uint32_t hold_ms;           // a seat stays taken this long after its member left
    uint32_t alone_ms;          // a room whose creator is alone this long is closed
    uint32_t reopen_ms;         // a room whose creator went waits this long for a member to open it again; 0: it is over
    const char *key;            // what a game needs to open a room; NULL: none are opened
    int (*random)(void *out, size_t size);      // the OS's random source; 1 on success
    void (*send)(void *context, uint64_t to, const uint8_t *datagram, size_t size);     // must not call back
    void *context;
} RelayConfig;

typedef struct {
    unsigned rooms, links, connecting;                      // now
    uint64_t opened, joined, refused;                       // rooms opened, links that came up, NO sent
    uint64_t forwarded, forwarded_bytes;
    uint64_t over_budget, open_control, strangers, malformed;   // datagrams dropped
} RelayStats;

typedef struct Relay Relay;

// The limits a server starts from; key, random, send and context are left empty.
RelayConfig relay_defaults(void);

// NULL when the config is unusable or memory or the random source fails.
Relay *relay_open(const RelayConfig *config, uint64_t now_ms);
void relay_close(Relay *relay);     // tells every game that its room is over

void relay_receive(Relay *relay, uint64_t from, const uint8_t *datagram, size_t size, uint64_t now_ms);
void relay_tick(Relay *relay, uint64_t now_ms);     // about every 50 ms

// Opens a room for the game at `creator`, which says HELLO with this nonce. 0, or the RELAY_NO_ reason. The one place
// a room begins: whatever decides who may open one calls this.
int relay_room_open(Relay *relay, const uint8_t name[RELAY_NAME], const uint8_t secret[RELAY_SECRET], uint64_t creator,
                    uint64_t nonce, unsigned capacity, uint16_t generation, uint64_t now_ms);

RelayStats relay_stats(const Relay *relay);

// What both ends make from the relay key.
int relay_key_secret(const char *key, uint8_t secret[RELAY_SECRET]);

#endif
