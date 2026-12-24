// The co-op hub: one room's members and the forwarding between them (docs/sim-online/hub.md). It is handed each
// datagram with the address it came from and the time, and answers through one send function. Nothing here opens a
// socket, starts a thread, reads a clock or allocates, and it reads no byte past the 16-byte header of a datagram
// that is not CONTROL.
//
// For the caller:
//   - The hub has no lock. Every function below that takes a CoopHub runs on one thread, the hub's: coop_hub_seat and
//     coop_hub_close as much as coop_hub_receive and coop_hub_tick.
//   - `send` is called from inside those functions. The datagram it gets is valid only during the call, and it must
//     not call back into the hub (a loopback that delivers at once queues instead).
//   - `token` returns numbers nobody can guess: from the OS's random source (BCryptGenRandom, getrandom). The room's
//     generation is the caller's to choose and comes from the same source.
//   - Times are milliseconds of one clock. A time earlier than one the hub was given before counts as no time passed.
#ifndef COOP_HUB_H
#define COOP_HUB_H

#include <stddef.h>
#include <stdint.h>

#include "coop_wire.h"

// The first payload byte of a CONTROL datagram. From a peer, the messages after HELLO carry the peer's token in the
// next 8 bytes; from the hub there is no token. The offsets of what follows are below.
enum {
    COOP_HUB_HELLO = 1,         // a game: asks for a seat
    COOP_HUB_WELCOME = 2,       // hub: the seat
    COOP_HUB_PEER_JOINED = 3,   // hub: a member joined; of a provisional seat, to the creator alone
    COOP_HUB_PEER_LEFT = 4,     // hub: a member left
    COOP_HUB_FULL = 5,          // hub: no seat for that HELLO
    COOP_HUB_KICK = 6,          // the creator: that member leaves
    COOP_HUB_END = 7,           // a member: it leaves, and from the creator the room ends. Hub: you are out
    COOP_HUB_ALIVE = 8,         // a member: the keep-alive. Hub, in answer: the whole membership
    COOP_HUB_CHALLENGE = 9,     // hub: say HELLO again with this cookie
};

// Where each field of a CONTROL payload is, and the payload's length. Numbers of 8 bytes are little-endian. A roster
// is one byte with bit (id - 1) set for each seated member; "seatings" is one seating number per seat.
enum {
    COOP_HUB_HELLO_NONCE = 1,   // 8 bytes
    COOP_HUB_HELLO_COOKIE = 9,  // 8 bytes: from CHALLENGE; anything in the first HELLO
    COOP_HUB_HELLO_SIZE = 17,

    COOP_HUB_CHALLENGE_NONCE = 1,   // the HELLO's
    COOP_HUB_CHALLENGE_COOKIE = 9,
    COOP_HUB_CHALLENGE_SIZE = 17,

    COOP_HUB_WELCOME_PEER = 1,
    COOP_HUB_WELCOME_CREATOR = 2,
    COOP_HUB_WELCOME_CAPACITY = 3,
    COOP_HUB_WELCOME_ROSTER = 4,
    COOP_HUB_WELCOME_TOKEN = 5,     // 8 bytes
    COOP_HUB_WELCOME_NONCE = 13,    // the HELLO's
    COOP_HUB_WELCOME_SEATINGS = 21, // COOP_MAX_PEERS bytes
    COOP_HUB_WELCOME_SIZE = 25,

    COOP_HUB_PEER_JOINED_PEER = 1,
    COOP_HUB_PEER_JOINED_ROSTER = 2,
    COOP_HUB_PEER_JOINED_SEATED = 3,    // 1, or 0 for a provisional seat
    COOP_HUB_PEER_JOINED_SEATING = 4,
    COOP_HUB_PEER_JOINED_SIZE = 5,

    COOP_HUB_PEER_LEFT_PEER = 1,
    COOP_HUB_PEER_LEFT_REASON = 2,
    COOP_HUB_PEER_LEFT_ROSTER = 3,
    COOP_HUB_PEER_LEFT_SEATING = 4,     // of the member that left
    COOP_HUB_PEER_LEFT_SIZE = 5,

    COOP_HUB_FULL_NONCE = 1,    // the HELLO's
    COOP_HUB_FULL_SIZE = 9,

    COOP_HUB_TOKEN = 1,         // 8 bytes, in every message of a member

    COOP_HUB_KICK_PEER = 9,
    COOP_HUB_KICK_SEATING = 10, // of the member meant
    COOP_HUB_KICK_SIZE = 11,

    COOP_HUB_END_REASON = 9,    // from a member
    COOP_HUB_END_SIZE = 10,
    COOP_HUB_ENDED_REASON = 1,  // from the hub
    COOP_HUB_ENDED_SIZE = 2,

    COOP_HUB_ALIVE_SIZE = 9,            // from a member
    COOP_HUB_ALIVE_CREATOR = 1,         // the answer
    COOP_HUB_ALIVE_ROSTER = 2,
    COOP_HUB_ALIVE_PROVISIONAL = 3,     // a roster of the provisional seats; 0 unless the answer is for the creator
    COOP_HUB_ALIVE_SEATINGS = 4,        // COOP_MAX_PEERS bytes
    COOP_HUB_ALIVE_ANSWER_SIZE = 8,

    COOP_HUB_CONTROL_MAX = COOP_WIRE_HEADER + COOP_HUB_WELCOME_SIZE,   // the longest CONTROL datagram
};

// Why a member left or the room ended.
enum {
    COOP_HUB_LEFT = 1,          // it said END
    COOP_HUB_LOST = 2,          // nothing was heard from it for loss_ms
    COOP_HUB_KICKED = 3,
    COOP_HUB_CLOSED = 4,        // the room ended: its creator left, or coop_hub_close
    COOP_HUB_NOT_MEMBER = 5,    // the answer to ALIVE from an address that holds no seat
    COOP_HUB_NOT_SEATED = 6,    // a provisional seat was not confirmed within seat_ms
    COOP_HUB_REFUSED = 7,       // the joiner holds another secret than the room's creator
};

// Why a datagram was dropped; the index of CoopHub.dropped.
enum {
    COOP_HUB_DROP_OVERSIZE,     // longer than datagram_max
    COOP_HUB_DROP_MALFORMED,    // no valid header; a CONTROL datagram that is part of a split message, has a payload
                                // of the wrong length, is an unknown message, or is a HELLO with src or dst not 0
    COOP_HUB_DROP_STRANGER,     // its address holds no seat
    COOP_HUB_DROP_SRC,          // src is not the peer id bound to its address
    COOP_HUB_DROP_GENERATION,   // not the room's generation
    COOP_HUB_DROP_DST,          // dst is the sender, no member, or (CONTROL) not 0; a KICK that names no such member
    COOP_HUB_DROP_TO_ALL,       // dst 0 and the kind is not STATE
    COOP_HUB_DROP_PROVISIONAL,  // to or from a provisional seat, and the other end is not the creator
    COOP_HUB_DROP_TOKEN,        // a CONTROL message without the member's token
    COOP_HUB_DROP_NOT_CREATOR,  // KICK from another member than the creator
    COOP_HUB_DROP_HELLO,        // HELLO with a new nonce from an address that holds a seat; it is answered FULL
    COOP_HUB_DROP_ENDED,        // the room has ended
    COOP_HUB_DROP_HOST_WAITS,   // HELLO from a host (host_mask) that already has a provisional seat
    COOP_HUB_DROP_COUNT
};

enum {
    COOP_HUB_SEAT_FREE,
    COOP_HUB_SEAT_PROVISIONAL,  // waits for coop_hub_seat; it reaches the creator and nobody else
    COOP_HUB_SEAT_SEATED,
    COOP_HUB_SEAT_HELD,         // its member left less than hold_ms ago; nobody gets it yet
};

// Sends one datagram to an address. The hub does not look at the result: a datagram may be lost.
typedef void (*CoopHubSend)(void *context, uint64_t to, const uint8_t *datagram, size_t size);

typedef struct {
    uint8_t capacity;        // seats, 2 to COOP_MAX_PEERS
    uint8_t confirm_seats;   // 1: a joiner's seat is provisional until coop_hub_seat (dtls: the hub
                             // runs in the creator's game and sees the pair link; relay: the creator says it)
    uint8_t challenge;       // 1: a HELLO takes a seat only with the cookie its address was sent, so a HELLO with a
                             // made-up source address takes none (every backend that reads from a network)
    uint64_t host_mask;      // with confirm_seats, not 0: addresses equal under this mask are one host, which may
                             // have one provisional seat at a time: a HELLO from another address of a host whose
                             // seat still waits is not answered, so one host cannot hold every seat that waits
    uint16_t generation;     // the room's session generation
    uint32_t datagram_max;   // a longer datagram is dropped; at least COOP_HUB_CONTROL_MAX
    uint32_t loss_ms;        // a member silent this long has left; not 0
    uint32_t hold_ms;        // a seat stays taken this long after its member left: the game holds the place as long
    uint32_t seat_ms;        // a provisional seat not confirmed in this time is taken back; not 0 with confirm_seats
    uint64_t creator_address;   // the game that created the room: it is peer 1 from the start, and it gets its
    uint64_t creator_nonce;     // WELCOME, with its token, by saying HELLO from this address with this nonce
    CoopHubSend send;
    void *context;           // send's first argument
    uint64_t (*token)(void *token_context);   // a new unpredictable number per call
    void *token_context;
} CoopHubConfig;

typedef struct {
    uint8_t state;           // COOP_HUB_SEAT_*
    uint8_t seating;         // how many games were given this seat, 1 to 255 and round again to 1; 0: none yet. It
                             // tells two members that had the same peer id apart
    uint8_t seated_as;       // the seating number of its last seated member: what members other than the creator
                             // are told, so that they hear nothing of a provisional seat
    uint64_t address;        // where its HELLO came from
    uint64_t token, nonce;
    uint64_t since;          // when it was last heard; of a held seat, when its member left
    uint64_t joined;         // when its HELLO was answered
} CoopHubSeat;

// One room. Read its fields; change them only through the functions below.
typedef struct {
    CoopHubConfig config;
    CoopHubSeat seat[COOP_MAX_PEERS];   // seat[i] is peer id i + 1
    uint8_t creator;                    // its peer id: 1 while the room lasts. Take it from here or from WELCOME
    uint8_t ended;
    uint32_t sequence;                  // of the hub's own datagrams
    uint64_t key[2];                    // of the cookies
    uint64_t forwarded;                 // datagrams handed on, counted once per destination
    uint64_t dropped[COOP_HUB_DROP_COUNT];
} CoopHub;

// Starts a room with its creator seated as peer 1. 0, with *hub unchanged, when the config is one no room can run
// on: a capacity out of range, send or token missing, datagram_max under COOP_HUB_CONTROL_MAX, loss_ms 0, or
// confirm_seats with seat_ms 0. A room that ended starts its next generation by another coop_hub_open.
int coop_hub_open(CoopHub *hub, const CoopHubConfig *config, uint64_t now_ms);

// One received datagram and the address it came from.
void coop_hub_receive(CoopHub *hub, uint64_t from, const uint8_t *datagram, size_t size, uint64_t now_ms);

// Time passing: silent members leave, held seats come free, unconfirmed provisional seats are taken back. Call it
// several times a second.
void coop_hub_tick(CoopHub *hub, uint64_t now_ms);

// Confirms a provisional seat: every member, the joiner included, is told PEER_JOINED. 0 when that peer id holds no
// provisional seat.
int coop_hub_seat(CoopHub *hub, unsigned peer, uint64_t now_ms);

// Takes a provisional seat back before seat_ms is over, when the pair link showed that the joiner holds another secret:
// its game is told END (REFUSED) and the seat is free at once. 0 as above.
int coop_hub_refuse(CoopHub *hub, unsigned peer, uint64_t now_ms);

// Ends the room: every member is told END with this reason, and every later datagram is dropped.
void coop_hub_close(CoopHub *hub, unsigned reason);

// Bit (id - 1) is set for each seated member.
unsigned coop_hub_roster(const CoopHub *hub);

#endif
