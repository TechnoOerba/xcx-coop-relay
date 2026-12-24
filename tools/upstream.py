"""The files taken unmodified from jmars125/xcx-recomp: the hub, the datagram, the link and Mbed TLS. The server runs the
same library as the game, so nothing under upstream/ is ever edited here.

    python tools/upstream.py                          check every file against upstream/pins.json
    python tools/upstream.py --from CHECKOUT COMMIT   copy them from that commit of a checkout and write the pins
"""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent / 'upstream'
FILES = ['LICENSE', 'runtime/coop_hub.c', 'runtime/coop_hub.h', 'runtime/coop_wire.c', 'runtime/coop_wire.h',
         'runtime/coop_link.c', 'runtime/coop_link.h', 'runtime/platform/udp.c', 'runtime/platform/platform.h',
         'runtime/platform/fp_x86.h']
TREES = ['deps/mbedtls']


def check():
    """Every pinned file has its hash and nothing else sits beside them; raises ValueError otherwise."""
    pins = json.loads((TOP / 'pins.json').read_text(encoding='utf-8'))
    here = {p.relative_to(TOP).as_posix(): p for p in TOP.rglob('*') if p.is_file() and p.name != 'pins.json' or
            p.is_file() and p.parent != TOP}
    if set(here) != set(pins['files']):
        raise ValueError(f'upstream/ and its pins differ: {sorted(set(here) ^ set(pins["files"]))[:5]}')
    for name, digest in pins['files'].items():
        if hashlib.sha256(here[name].read_bytes()).hexdigest() != digest:
            raise ValueError(f'upstream/{name} is not the pinned file')
    return pins


def copy(checkout, commit):
    def git(*args):
        return subprocess.run(['git', '-C', checkout, *args], check=True, capture_output=True).stdout
    sha = git('rev-parse', commit + '^{commit}').decode().strip()
    names = FILES + git('ls-tree', '-r', '--name-only', sha, *TREES).decode().split('\n')
    pins = {}
    for name in filter(None, names):
        data = git('show', f'{sha}:{name}')
        path = TOP / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        pins[name] = hashlib.sha256(data).hexdigest()
    text = json.dumps({'repository': 'jmars125/xcx-recomp', 'commit': sha, 'files': pins}, indent=1) + '\n'
    (TOP / 'pins.json').write_text(text, encoding='utf-8', newline='\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description='Checks or copies the files taken from xcx-recomp.')
    ap.add_argument('--from', dest='source', nargs=2, metavar=('CHECKOUT', 'COMMIT'))
    a = ap.parse_args()
    try:
        if a.source:
            copy(*a.source)
        pins = check()
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        sys.exit(str(e))
    print(f'{len(pins["files"])} files are those of {pins["repository"]} {pins["commit"][:9]}')
