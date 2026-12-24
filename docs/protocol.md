# How a game talks to the relay

A relay runs the hub of many rooms ([hub.md] in xcx-recomp) for games that can't reach each other directly. It is
written for whoever works on the game's `relay` backend. The code is `src/relay.c`.

Two kinds of traffic go between a game and the relay, on one UDP port:

- **What the games say to each other** goes as it does on `dtls`: `LINK` datagrams of the pair links, which the hub
  forwards without reading. The games encrypt it end to end. The relay adds nothing to it.
- **What a game says to the hub** (`CONTROL`: joining, leaving, the keep-alive) carries the seat's token, so it goes
  through an encrypted link between that game and the relay. The hub never sees a `CONTROL` datagram that came openly,
  and never sends one openly.

## A room's id and its name

The invite carries the **room id**: 16 characters of the invite's alphabet, 80 random bits. Whoever holds it may join.
It never travels openly. Two values are made from it, with SHA-256 over a label (its closing zero byte included) and the
16 characters:

| Value | Label | Used as |
|---|---|---|
| name, the first 16 bytes | `xcx co-op relay room name 1` | what a game openly asks for the room by |
| link secret, 32 bytes | `xcx co-op relay room link 1` | the secret of the link to the relay |

For the room id `0123456789ABCDEF` these are, in hex (the tests hold the relay to them):

- name `767c48c03ad866651f3199adaa34b35c`
- link secret `b6e971ae8317931de82f30536f7412ada69b28376bb2d605903815b085c843fe`

The invite's other secret, of the pair links, never goes to the relay in any form.

## The relay's own datagrams

They have the co-op header with kind `LINK`, `src` 0, `dst` 0, generation 0 and one part. No hub and no game forwards or
takes such a datagram, so they can't be mistaken for a pair link's. The first byte after the header says what it is:

| First byte | From | Then | Meaning |
|---|---|---|---|
| 1 `ASK` | game | service (1), nonce (8), cookie (8), name (16) | Asks for a link |
| 2 `CHALLENGE` | relay | nonce (8), cookie (8) | Ask again with this cookie |
| 3 `GO` | relay | nonce (8) | The relay waits for the link to begin |
| 4 `NO` | relay | nonce (8), reason (1) | No link; the reasons are below |
| 20 to 23 | both | | A DTLS record: this is a datagram of the link, starting at this byte |

Services: 1 joins the room of that name. 2 opens a new room; the name is zeros. Anything else is refused.

## Joining

1. The game sends `ASK` with a random nonce, and repeats it every 500 ms until it is answered.
2. The first answer is `CHALLENGE`. The relay has kept nothing: the cookie is made from the address, the nonce, what was
   asked and the time, and it lasts 30 to 60 seconds. This proves the address before anything costs the relay work.
3. The game repeats `ASK` with the cookie. `GO` says that the relay has a link ready for that address.
4. The game calls: `coop_link` with itself as 2, the relay as 1, the service as the generation, and the link secret.
5. When the link is up, the game says the hub's `HELLO` in it, and everything else it has to say to the hub. The
   messages in the link are whole `CONTROL` datagrams, header included. The hub's cookie is not used, since the address
   is proven and the game has shown that it knows the room id.

From `WELCOME` on, the game sends the pair links' datagrams openly beside the link.

A game that has a seat keeps its link until a new one **for the same room** is up at its address (a restart). While it has
its seat, asking for anything else from that address is answered `NO` (busy). So somebody on a member's path can't put
it out unless they also hold that room's id. A game that opens another room uses a new port.

A link whose game has no seat for 10 seconds is closed, and one that whose game hasn't called within 3 seconds of `GO`. A link is good for
one seat: a game that left, was kicked or was lost asks for a new link. The relay reads 20 control messages a second from one
game and drops the rest. Kicking doesn't keep anybody out who still has the invite: they can join again.

The relay ignores a DTLS alert that comes openly (epoch 0), since anybody could have sent it; the game should do the same.
Other forged datagrams can still spoil a link that is coming up. A game whose link breaks, or isn't up within 10 seconds,
begins again with a new nonce; it reports a wrong invite or key only after a few tries end as refused.

## Opening a room

The room id is new, so the relay can't have a link secret made from it. The link of service 2 uses the server's
**relay key**, as SHA-256 over `xcx co-op relay open 1`, its zero byte and the key. For the key `a key for the
tests` that is `d3f579055be71a47265ef20932e6c96be49cdaf7fcad4755e933c3ba87f3333b`. When it is up the game sends, in the
link and with the same header as above:

| First byte | From | Then | Meaning |
|---|---|---|---|
| 5 `OPEN` | game | capacity (1), generation (2), the nonce of its `HELLO` (8), room id (16) | Opens the room |
| 6 `OPENED` | relay | that nonce (8) | It is open; say `HELLO` in this same link |
| 4 `NO` | relay | that nonce (8), reason (1) | Not opened |

`OPEN` may be repeated until it is answered; one of the wrong length is not. An id stays taken for 10 seconds after its room
ended (reason 3). A wrong relay key counts as four joins of that address.

**The relay key is shared**, so it doesn't prove which end is the server. Somebody who has it and controls the creator's path
can pose as the relay while the room is opened, and learn the room id. With it they can join the room's hub, disturb the
room and end it, but not read the game. A server whose key is known to everyone offers its creators no more than that.

 This part is still under discussion on xcx-recomp#396.

## Reasons of `NO`

| Reason | Meaning |
|---|---|
| 1 | No room of that name, or this server opens no rooms |
| 2 | Busy: too many games are joining, from this address or in all. Try again in a few seconds |
| 3 | The server has no room left, or this address has as many rooms open as it may |
| 4 | Not something this relay does: another service, or an `OPEN` that makes no sense |

## What somebody on the path can do

Drop or delay, as anywhere; see addresses, sizes and which of a relay's rooms a game asks for by its name. They can't read
or repeat a control message, or read the game (but see the relay key, above). A forwarded datagram with a made-up source is dropped by the receiver's pair
link.
Somebody who has the room id and controls a joiner's path can pose as the relay to it, and gains no more than that.

[hub.md]: https://github.com/jmars125/xcx-recomp/blob/master/docs/sim-online/hub.md
