// The co-op datagram's header, and splitting and joining messages (coop_wire.h, docs/sim-online/wire.md).
//
// Why split here and not leave it to IP: the game fills each of its packets to the capacity its network backend
// states, 1,400 bytes today, and about 1,200 bytes is what crosses any internet path in one piece. A transport
// therefore sends many of the game's packets as two datagrams (the measured share is in the doc), each with its own
// header, so that the hub forwards a part as it forwards any datagram and each part can be encrypted on its own.
//
// No state but the caller's: the functions run on whatever thread calls them, and one CoopWireJoin belongs to one
// caller at a time.
#include "coop_wire.h"

#include <string.h>

static int sendable(const CoopWireHeader *h) {
    return h->version == COOP_WIRE_VERSION && h->kind >= COOP_WIRE_CONTROL && h->kind <= COOP_WIRE_LINK &&
           !(h->flags & 0xf0) && h->parts >= 1 && h->parts <= COOP_WIRE_PARTS_MAX && h->part < h->parts;
}

int coop_wire_put(const CoopWireHeader *h, uint8_t out[COOP_WIRE_HEADER]) {
    if (!h || !out || !sendable(h)) return 0;
    out[0] = (uint8_t)h->version, out[1] = (uint8_t)(h->version >> 8);
    out[2] = h->kind, out[3] = h->flags, out[4] = h->src, out[5] = h->dst;
    out[6] = (uint8_t)h->generation, out[7] = (uint8_t)(h->generation >> 8);
    for (int i = 0; i < 4; i++) out[8 + i] = (uint8_t)(h->sequence >> 8 * i);
    out[12] = (uint8_t)h->split_id, out[13] = (uint8_t)(h->split_id >> 8);
    out[14] = h->part, out[15] = h->parts;
    return 1;
}

int coop_wire_get(const uint8_t *d, size_t size, CoopWireHeader *h, const uint8_t **payload, size_t *payload_size) {
    if (!d || !h || !payload || !payload_size || size < COOP_WIRE_HEADER) return 0;
    CoopWireHeader got = {
        .version = (uint16_t)(d[0] | d[1] << 8), .kind = d[2], .flags = d[3], .src = d[4], .dst = d[5],
        .generation = (uint16_t)(d[6] | d[7] << 8),
        .sequence = (uint32_t)d[8] | (uint32_t)d[9] << 8 | (uint32_t)d[10] << 16 | (uint32_t)d[11] << 24,
        .split_id = (uint16_t)(d[12] | d[13] << 8), .part = d[14], .parts = d[15],
    };
    if (!sendable(&got)) return 0;
    *h = got, *payload = d + COOP_WIRE_HEADER, *payload_size = size - COOP_WIRE_HEADER;
    return 1;
}

unsigned coop_wire_split(const CoopWireHeader *h, const uint8_t *message, size_t size, size_t budget, CoopWireEmit emit,
                         void *context, uint32_t *next_sequence) {
    if (h && next_sequence) *next_sequence = h->sequence;
    if (!h || !emit || (size && !message) || size > COOP_WIRE_MESSAGE_MAX || budget <= COOP_WIRE_HEADER) return 0;
    size_t room = budget - COOP_WIRE_HEADER;
    if (room > COOP_WIRE_MESSAGE_MAX) room = COOP_WIRE_MESSAGE_MAX;
    size_t parts = size ? (size + room - 1) / room : 1;
    if (parts > COOP_WIRE_PARTS_MAX) return 0;
    // Equal parts with a shorter last one: the receiver places a part by its number times this size.
    size_t stride = (size + parts - 1) / parts;
    CoopWireHeader each = *h;
    each.parts = (uint8_t)parts, each.part = 0;
    uint8_t datagram[COOP_WIRE_HEADER + COOP_WIRE_MESSAGE_MAX];
    if (!coop_wire_put(&each, datagram)) return 0;   // refuse before the first datagram leaves
    for (size_t i = 0; i < parts; i++) {
        size_t at = i * stride, n = i + 1 < parts ? stride : size - at;
        each.part = (uint8_t)i, each.sequence = h->sequence + (uint32_t)i;
        coop_wire_put(&each, datagram);
        if (n) memcpy(datagram + COOP_WIRE_HEADER, message + at, n);
        // The sequence is spent once emit has the datagram, whatever emit answers: part of it may be on its way.
        if (next_sequence) *next_sequence = each.sequence + 1;
        if (!emit(context, datagram, COOP_WIRE_HEADER + n)) return 0;
    }
    return (unsigned)parts;
}

int coop_wire_join(CoopWireJoin *j, const CoopWireHeader *h, const uint8_t *payload, size_t n, const uint8_t **message,
                   size_t *size) {
    if (!j || !h || !message || !size || (n && !payload) || !sendable(h)) return -1;
    // What is left of a message whose sender has moved on (or whose sequence is nowhere near this one) is dropped:
    // its missing parts are not coming, and it must not wait for split_id to come round again.
    uint32_t first = h->sequence - h->part;
    for (int i = 0; i < COOP_WIRE_JOIN_SLOTS; i++) {
        uint32_t gone = first - j->slot[i].first;
        if (j->slot[i].used && gone >= COOP_WIRE_STALE && gone <= 0u - COOP_WIRE_STALE) j->slot[i].used = 0;
    }
    if (h->parts == 1) {
        if (n > COOP_WIRE_MESSAGE_MAX) return -1;
        *message = payload, *size = n;
        return 1;
    }
    int at = -1, oldest = 0;
    for (int i = 0; i < COOP_WIRE_JOIN_SLOTS; i++) {
        if (j->slot[i].used && j->slot[i].split_id == h->split_id && j->slot[i].kind == h->kind &&
            j->slot[i].generation == h->generation && j->slot[i].parts == h->parts && j->slot[i].first == first) {
            at = i;
            break;
        }
        // A free slot counts as older than any message; among messages, the one begun longest ago.
        if (!j->slot[i].used ? j->slot[oldest].used || i < oldest
                             : j->slot[oldest].used && j->clock - j->slot[i].age > j->clock - j->slot[oldest].age)
            oldest = i;
    }
    uint32_t bit = 1u << h->part;
    int last = h->part == h->parts - 1;
    size_t before = (size_t)(h->parts - 1);   // parts in front of the last one
    if (at >= 0 && j->slot[at].have & bit) return 0;   // a repeat changes nothing, whatever its size
    size_t stride = at < 0 ? 0 : j->slot[at].stride;
    size_t tail = at >= 0 && j->slot[at].have >> before & 1 ? j->slot[at].last_size : 0;
    if (!last && !stride) stride = n;
    if (last) tail = n;
    // Every part but the last has one size, none is empty, the last is no longer than the others, and it all fits.
    if (!n || n > COOP_WIRE_MESSAGE_MAX || (!last && n != stride) || (stride && tail > stride) ||
        stride * before + tail > COOP_WIRE_MESSAGE_MAX || (!stride && tail * h->parts > COOP_WIRE_MESSAGE_MAX)) {
        if (at >= 0) j->slot[at].used = 0;
        return -1;
    }
    // Only a part that passed takes a slot, so a refused part of a new message costs no other message its place.
    if (at < 0) {
        at = oldest;
        j->slot[at].used = 1, j->slot[at].kind = h->kind, j->slot[at].parts = h->parts, j->slot[at].last_at_end = 0;
        j->slot[at].split_id = h->split_id, j->slot[at].generation = h->generation, j->slot[at].first = first;
        j->slot[at].stride = 0, j->slot[at].last_size = 0, j->slot[at].have = 0, j->slot[at].age = j->clock++;
    }
    if (!last) {
        j->slot[at].stride = (uint16_t)stride;
        memcpy(j->slot[at].data + h->part * stride, payload, n);
    } else {
        // Where the last part belongs is known once another part told the part size. Until then it waits at the end
        // of the buffer, which the parts in front of it never reach (their size times their number plus this part fits).
        j->slot[at].last_size = (uint16_t)n, j->slot[at].last_at_end = !stride;
        memcpy(stride ? j->slot[at].data + before * stride : j->slot[at].data + COOP_WIRE_MESSAGE_MAX - n, payload, n);
    }
    j->slot[at].have |= bit;
    if (j->slot[at].have != (1u << h->parts) - 1) return 0;
    stride = j->slot[at].stride, tail = j->slot[at].last_size;
    if (j->slot[at].last_at_end)
        memmove(j->slot[at].data + before * stride, j->slot[at].data + COOP_WIRE_MESSAGE_MAX - tail, tail);
    j->slot[at].used = 0;
    *message = j->slot[at].data, *size = before * stride + tail;
    return 1;
}
