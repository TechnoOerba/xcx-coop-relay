# Hosting a relay

What somebody needs to run this server for their friends, or for everybody. It takes about a quarter of an hour on a
rented Linux machine, and the game needs no change: whoever opens rooms puts the server's address and key in `xcx.ini`,
and the others only get an invite.

## What to rent

- The smallest Linux machine a provider has. The server uses one processor core and a few megabytes of memory.
- A public **IPv4** address of its own. An invite holds an IPv4 address, so a machine with IPv6 only won't do, and when
  the address changes, invites given out before it stop working.
- A place near the players. Everything two players say to each other goes through the server, so its distance is added
  to their delay.
- Enough traffic: [How much traffic](#how-much-traffic).
- Billing by the hour is handy for a first try.

The commands below are for Debian 12 and Ubuntu 22.04 or newer, as root (put `sudo` before each if you aren't).

## Setting it up

**1. Download it.** This takes the newest [release](https://github.com/TechnoOerba/xcx-coop-relay/releases) for the
machine's processor (x86-64 or ARM) and checks that it arrived whole:

```sh
apt update && apt install -y curl
NAME=coop-relay-linux-$(uname -m).tar.gz
FROM=https://github.com/TechnoOerba/xcx-coop-relay/releases/latest/download
curl -fLO $FROM/$NAME && curl -fLO $FROM/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar xzf $NAME && cd coop-relay
install -m 755 coop-relay /usr/local/bin/coop-relay
```

`sha256sum` should say `OK`. To build it yourself instead, see [Building it](#building-it).

**2. Give it its settings.** The key is what somebody needs to open rooms here; this makes a random one and shows it:

```sh
install -m 600 deploy/relay.conf.example /etc/coop-relay.conf
KEY=$(tr -dc 'a-z0-9' < /dev/urandom | head -c 24)
echo "key = $KEY" >> /etc/coop-relay.conf
echo "$KEY"
```

The other settings are in the [README](../README.md#settings).

**3. Let the system give the socket enough room.** Linux allows a program much smaller buffers than the server asks for,
and a burst from many rooms then loses datagrams:

```sh
printf 'net.core.rmem_max = 8388608\nnet.core.wmem_max = 8388608\n' > /etc/sysctl.d/60-coop-relay.conf
sysctl --system
```

**4. Start it, now and after every restart of the machine.**

```sh
install -m 644 deploy/coop-relay.service /etc/systemd/system/coop-relay.service
systemctl daemon-reload
systemctl enable --now coop-relay
journalctl -u coop-relay -n 5
```

The last command should show `listening on UDP port 26900; games with the key can open rooms`.

**5. Open UDP port 26900**, in the machine's own firewall if it has one (`ufw allow 26900/udp`) and in the provider's,
which is often a page of its own in the control panel. It has to be **UDP**.

## Trying it

Whoever creates the room puts this in `xcx.ini`:

```text
coop_network = 2
coop_relay = <the server's address>:26900
coop_relay_key = <the key>
```

Then they create a private squad in the game and send the invite to a friend, who types or pastes it. The friend needs
no setting. On the server, `journalctl -u coop-relay -f` prints a line of counts every minute: `rooms 1 links 2` means
that both are there.

When a room can't be opened, the game's log (`xcx.log`) says why:

| What you see | What it is |
|---|---|
| `no answer` in the game's log | The port isn't open, or the address is wrong |
| `the relay server has another key` in the game's log | The key in `xcx.ini` isn't the server's |
| `the relay server is busy or full` in the game's log | Every room is taken, or this address has 4 open: `rooms`, `rooms_per_address` |
| `over budget` goes up in the server's log | The rooms want more than the limits allow: raise `room_kilobytes_per_second` or `all_kilobytes_per_second` |

## Who may open rooms

- **A key you give to friends** keeps the server for them. Whoever has it can open rooms, and pass it on.
- **A key you publish** makes it a server for everybody. The limits in the README then matter: each network address may
  open 4 rooms, and all rooms share `all_kilobytes_per_second`.

To change the key, edit `/etc/coop-relay.conf` and run `systemctl restart coop-relay`. **A restart ends every room.** The
same goes for an update.

## What the server knows

- It can't read what the players' games send each other: those messages are encrypted from game to game, with a secret
  that is in the invite and never reaches the server.
- It does see the players' network addresses, who shares a room, when, and how much they send. It keeps that in memory
  while the room lasts and writes none of it down. The log holds counts only.
- Through a relay the players don't see each other's addresses.
- Whoever runs the server can slow a room down or end it.

## How much traffic

Measured with the game on open ground, walking around, a Skell boarded, one player joining from far away:

| Players in the room | Usually | One second in twenty is above | Busiest second | An hour |
|---|---|---|---|---|
| 2 | 26 to 38 kB a second | 46 to 60 | 116 | about 140 MB |
| 3 | 59 to 68 kB a second | 104 to 119 | 224 | about 245 MB |

That is what the server sends. It receives as much again, and each datagram adds 28 bytes on the network, some 5 to 10
percent. Four players and a large fight have not been measured: expect more. Most providers count only what is sent, so
100 GB a month is enough for some 700 hours of a room of two.

`room_kilobytes_per_second` (1000) keeps one room from using up the server, and `all_kilobytes_per_second` (12000, about
100 Mbit/s) caps the whole. When traffic costs money where you host, lower the second one.

## Updating

Do step 1 of [Setting it up](#setting-it-up) again, then `systemctl restart coop-relay`. `coop-relay --version` says
which version is there. The settings stay.

A new version of the game may need a new version of the server. When the two don't fit, nobody can open or join a room.

## Building it

In place of the download in step 1, with the same result:

```sh
apt update && apt install -y clang python3 git
git clone https://github.com/TechnoOerba/xcx-coop-relay coop-relay
cd coop-relay
python3 tools/build.py --test
install -m 755 build/coop-relay /usr/local/bin/coop-relay
```

## On Windows

The release has a Windows package too, for a server on a computer of your own. Unpack it, copy
`deploy\relay.conf.example` to `relay.conf` beside `coop-relay.exe`, put your key in it, and run
`.\coop-relay.exe relay.conf` in a terminal in that folder. It runs until you close the window. UDP port 26900 has to be
open to the internet, in the Windows firewall and in the router.

## Taking it away

```sh
systemctl disable --now coop-relay
rm /etc/systemd/system/coop-relay.service /etc/coop-relay.conf /usr/local/bin/coop-relay /etc/sysctl.d/60-coop-relay.conf
systemctl daemon-reload
```
