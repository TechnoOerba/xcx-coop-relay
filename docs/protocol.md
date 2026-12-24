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

The invite carries the **room id**: 16 characters of the invite's alphabet, 80 random bits, and apart from it the pair
secret, another random value. The room id never travels, not even to the relay. A game makes two values from it:

1. `slow` = PBKDF2 with HMAC-SHA-256, the 16 characters as the password, the salt `xcx co-op relay room 1` (no closing
   zero), 100,000 rounds, 32 bytes. It takes 71 ms on a Steam Deck, so don't do it on the thread that draws.
2. The **name**, what a game openly asks for the room by: the first 16 bytes of SHA-256 of `slow` and a byte 1.
3. The **link secret**, the secret of the link to the relay: SHA-256 of `slow` and a byte 2.

Somebody who sees a name could try out room ids on their own computer until one fits. The rounds make that as much work
as guessing about 97 random bits.

For the room id `0123456789ABCDEF` these are, in hex (the tests hold the stand-in game to them):

- name `9cda4c490b46e8f543a8669423599eca`
- link secret `a51a874106034c82e50a617f025b366b90ba2dd36a5d7d3bab6fa06eb36aaa6b`

The pair secret never goes to the relay in any form.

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

Services: 1 joins the room of that name, also one that waits to be opened again. 2 opens a new room; the name is zeros.
Anything else is refused.

## Joining

1. The game sends `ASK` with a random nonce, and repeats it every 500 ms until it is answered.
2. The first answer is `CHALLENGE`. The relay has kept nothing: the cookie is made from the address, the nonce, what was
   asked and the time, and it lasts 30 to 60 seconds. This proves the address before anything costs the relay work.
3. The game repeats `ASK` with the cookie. `GO` says that the relay has a link ready for that address.
4. The game calls: `coop_link` with itself as 2, the relay as 1, the service as the generation, and the link secret.
5. When the link is up, the game says the hub's `HELLO` in it, and everything else it has to say to the hub. The
   messages in the link are whole `CONTROL` datagrams, header included. The hub's cookie is not used, since the address
   is proven and the game has shown that it knows the room id.
6. `WELCOME` gives the game a seat that waits for the creator, as on `dtls`. From here on the game sends the pair links'
   datagrams openly beside the link, and it begins its pair link with the creator.
7. The game is in the room when **both** are so: the hub has it on the roster, and its own pair link with the creator is
   up. On `dtls` the second follows from the first, since the hub speaks through that link. Here it doesn't: a relay that
   isn't honest could say that anybody is seated.

## The creator confirms seats

The relay can't tell whether a joiner has the whole invite; the creator can, by their pair link. The hub tells it of a seat
that waits (`PEER_JOINED` with seated 0, and the answer to `ALIVE`). When the pair link is up, or shows another secret, the
creator says so in its link to the relay, with the same header as above:

| First byte | From | Then | Meaning |
|---|---|---|---|
| 7 `SEAT` | creator | peer id (1), seating number (1), generation (2), yes 1 or no 0 (1) | Confirms or takes back that seat |

There is no answer: the hub's own messages show what came of it, and the creator repeats it until they do. The seating number
keeps a late one from meaning the next joiner. A seat that is not confirmed within 10 seconds is taken back. Joiners from one
network address get their seats one after the other: a `HELLO` that has to wait is not answered, and is said again.

So a room id alone, without the pair secret, gets nobody into the room. Somebody who has one, and several network addresses,
can still keep others waiting: each address can hold one seat for 10 seconds at a time.

## How long a link lasts

A game that has a seat keeps its link until a new one **for the same room** is up at its address (a restart). While it has
its seat, asking for anything else from that address is answered `NO` (busy). So somebody on a member's path can't put
it out unless they also hold that room's id. A game that opens another room uses a new port.

A link whose game has no seat for 10 seconds is closed, and so is one whose game hasn't called within 3 seconds of `GO`.
A link is good for one seat in each generation of its room: a game that left, was kicked or was lost asks for a new link.
The relay reads 20 control messages a second from one game and drops the rest. Kicking doesn't keep anybody out who still
has the invite: they can join again.

The relay ignores a DTLS alert that comes openly (epoch 0), since anybody could have sent it. The game can't: the relay's
word that the secret or key is another one is such an alert. So a game whose link is refused tries once more, from a new
port and with a new nonce, and believes the second refusal. (More tries would use up the joins of its address.) Other forged
datagrams can still spoil a link that is coming up. A game whose link breaks, or isn't up within 10 seconds, begins again
the same way.

## Opening a room

The room id is new, so the relay can't have a link secret made from it. The link of service 2 uses the server's
**relay key**, as SHA-256 over `xcx co-op relay open 1`, its zero byte and the key. For the key `a key for the
tests` that is `d3f579055be71a47265ef20932e6c96be49cdaf7fcad4755e933c3ba87f3333b`. When it is up the game sends, in the
link and with the same header as above:

| First byte | From | Then | Meaning |
|---|---|---|---|
| 5 `OPEN` | game | capacity (1), generation (2), the nonce of its `HELLO` (8), name (16), link secret (32) | Opens the room |
| 6 `OPENED` | relay | that nonce (8) | It is open; say `HELLO` in this same link |
| 4 `NO` | relay | that nonce (8), reason (1) | Not opened |

`OPEN` may be repeated until it is answered; one of the wrong length is not. A name stays taken for 10 seconds after its room
ended, or `reopen_seconds` when it may be opened again (reason 3). The relay can't check that a name belongs to a room id, so somebody with
the relay key who saw a name can take it once the room is gone. That blocks the room and nothing else. A wrong relay key counts as four joins of that address.

**The relay key is shared**, so it doesn't prove which end is the server. Somebody who has it and controls the creator's path
can pose as the relay while the room is opened, and learn the name and the link secret. With those they can disturb the room
and end it, but not read the game. A server whose key is known to everyone offers its creators no more than that.

## Opening a room again

The setting `reopen_seconds` turns this on. It is 0 by default, since no game sends `REOPEN` yet: the room is over when its
creator goes, whoever asks for it is told `NO` with reason 1, and `REOPEN` is told `NO` with reason 4.

When the creator leaves or is lost, the room ends for everybody. If others were in it, the relay keeps its name and link
secret for that time (60 seconds are meant), and one of them may open the next generation. It needs no relay key. It asks for a link with
service 1, or uses the one it has, and says in it:

| First byte | From | Then | Meaning |
|---|---|---|---|
| 8 `REOPEN` | game | capacity (1), generation (2), the nonce of its `HELLO` (8), the token of its last seat (8) | Opens the room again |

The token shows that it was in the room when that ended: neither the creator that went, nor somebody who left, was kicked or
was never confirmed. The generation has to be another than the last. The answers are `OPENED` and `NO`, as above; `NO` with
reason 3 also means that another member was first, or that the relay still waits for the creator (10 seconds after its last
word). Who should be the one is for the games to agree on.

The others ask for a link and say `HELLO`, and get a seat once the room is open. Until then the relay doesn't answer it,
and keeps every link that it still hears from; one that is silent for 11 seconds is closed. Whoever has a link when the
time is over is told `NO` with reason 1. The room counts for the address of whoever opened it last.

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
Somebody who has the room id and controls a joiner's path can pose as the relay to it. They could then tell two joiners that
the other one is the creator. So the creator's peer id is part of the password of the pair links (xcx-recomp's
`coop_link.c`). On a link to the relay, which uses the same code, the relay stands in its place: 1.

[hub.md]: https://github.com/jmars125/xcx-recomp/blob/master/docs/sim-online/hub.md
