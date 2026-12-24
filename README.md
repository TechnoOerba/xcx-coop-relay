# Co-op relay

A small server for co-op rooms of [xcx-recomp](https://github.com/jmars125/xcx-recomp) whose players can't reach each
other directly, because nobody can open a port. It runs the hub of many rooms in one process and forwards what the games
send each other, which it can't read. It is piece 13 of the co-op plan, xcx-recomp#396.

**Status:** the server and its tests. The game's side, the `relay` backend, is on its way into xcx-recomp. Two and three
copies of the game have played through a server on the same computer; two computers have not been tried.

- [docs/hosting.md](docs/hosting.md): running one for your friends or for everybody, from an empty rented machine.
- [docs/protocol.md](docs/protocol.md): how a game talks to it.
- `src/relay.c`: all of the server but the socket. `src/main.c`: the socket and the settings.
- `upstream/`: the hub, the datagram, the link and Mbed TLS, unmodified from xcx-recomp's branch with the `relay`
  backend. `python tools/upstream.py` checks that they are.
- [Releases](https://github.com/TechnoOerba/xcx-coop-relay/releases): the server for Linux (x86-64 and ARM) and Windows,
  built by GitHub from this source (`.github/workflows/build.yml`).
- `python tools/build.py --test` builds the server and runs the tests. It needs clang and Python, and no game files.

## Settings

`coop-relay SETTINGS-FILE` reads lines of `name = value`; `#` begins a comment line.

| Name | Default | |
|---|---|---|
| `key` | none | What a player needs to open rooms here, 8 to 64 characters. Without one no rooms are opened. Joiners don't need it |
| `port` | 26900 | The UDP port |
| `listen` | every network | The IPv4 address to listen on |
| `rooms` | 64 | Rooms at once |
| `rooms_per_address` | 4 | Rooms opened from one network address |
| `joins_per_minute` | 20 | Joins from one network address |
| `joining_at_once` | 256 | Joins under way in all; those that open rooms may be half of them |
| `links_per_second` | 30 | Joins begun in all, a third as many again to open rooms. Each takes some milliseconds of the server |
| `room_kilobytes_per_second` | 1000 | What one room may forward. Three players exploring together reached 224 in their busiest second ([how much traffic](docs/hosting.md#how-much-traffic)) |
| `all_kilobytes_per_second` | 12000 | What all rooms together may forward: a cap on the server's traffic, but for the small messages of joining and staying |
| `close_empty_after_minutes` | 120 | When a room whose creator is alone is closed |
| `reopen_seconds` | 0 | How long a room whose creator left waits for another player to open it again. 0: the room is over at once. No game can open one again yet, so anything else only keeps joiners waiting; 60 is meant for when they can |
| `log_seconds` | 60 | How often a line of counts is printed; 0 for never |

A comment needs a line of its own. A forwarded datagram counts as 60 bytes more than its size and as at least 300, since a
small one costs the server as much work as a large one. When there is not enough for all, every room gets an equal part
of what the server forwards and every player an equal part of the room's; what somebody leaves unused goes to the others.

Somebody with several dozen addresses can slow down the opening of rooms, or stop it while they keep at it. Joining a room
that is open is kept apart from that, and so is play.

The log holds counts only: no addresses, no room ids, no key.

## License

[MIT](LICENSE). The files under `upstream/` keep their own: xcx-recomp's is MIT too ([LICENSE](upstream/LICENSE)), and Mbed
TLS is used under Apache 2.0 ([LICENSE](upstream/deps/mbedtls/LICENSE)).
