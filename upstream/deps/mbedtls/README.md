# Pinned Mbed TLS subset

`pristine/` holds the files of Mbed TLS 3.6.8 (the long-term support branch) that the co-op pair link
(`runtime/coop_link.c`, [docs/sim-online/link.md](../../docs/sim-online/link.md)) needs: DTLS 1.2 with the one cipher
suite `TLS-ECJPAKE-WITH-AES-128-CCM-8`. They are copied unmodified from `mbedtls-3.6.8.tar.bz2` (SHA-256
`bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b`, from the `mbedtls-3.6.8-sha256sum.txt` of the
[3.6.8 release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8)), and each is pinned by SHA-256 in
`pins.json`. `LICENSE` is the distribution's: Apache-2.0 OR GPL-2.0-or-later, used here under Apache-2.0.

`mbedtls/mbedtls_config.h` is ours. It configures the subset and takes the place of the library's file of that name,
which is not copied; this folder comes before `pristine/include` on the include path.

`tools/mbedtls_units.py` lists the files for the build and checks every pin. Run by itself it downloads the release
archive, checks it against `archive_sha256` and compares every file with it (`--archive FILE` for one on disk).

To move to a newer 3.6.x release: `python tools/mbedtls_units.py --update VERSION`. It takes the archive's hash from
the release's own sha256sum file (or `--sha256` from the release page), copies the same files from the archive, writes
`pins.json` again, updates the version here and in `THIRD_PARTY_NOTICES.md`, and names any file the new release no
longer has. Nothing is written until all of it is checked. A reviewer compares the new archive hash with Mbed TLS's. A
file the new release needs in addition shows as a failed compile or link. Check that the two workarounds in
[docs/sim-online/link.md](../../docs/sim-online/link.md) ("Two things the library needs from us") still hold and move the
version named there, then run `tests/coop_link_test.py`. Do not edit pristine files.

The co-op link takes datagrams from other players through this code, so its releases are followed: the weekly Mbed TLS
check (`.github/workflows/mbedtls-check.yml`) opens an issue when a 3.6.x release newer than the pin is out, says when
its release notes list security advisories, and closes the issue once the pin catches up.
