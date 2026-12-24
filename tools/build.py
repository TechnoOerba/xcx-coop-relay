"""Builds the relay server and its tests.

    python tools/build.py            the server, into build/
    python tools/build.py --test     the tests as well, and runs them
    python tools/build.py --release 1.2.3    the same with that version in it, and packs it into dist/
    python tools/build.py --linux SYSROOT    a Linux x86-64 server from another system

The compiler is clang: XCX_CLANG, or the one on PATH.
"""
import argparse
import io
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UP = ROOT / 'upstream'
sys.path.insert(0, str(ROOT / 'tools'))
import upstream  # noqa: E402

# c2x, not c23: clang 14 of Debian 12 and Ubuntu 22.04 only knows the older name, and newer ones take both.
WARN = ['-Wall', '-Wextra', '-Werror', '-Wno-c2x-extensions']
CORE = [ROOT / 'src' / 'relay.c', *(UP / 'runtime' / f'coop_{n}.c' for n in ('hub', 'wire', 'link'))]
SERVER = [ROOT / 'src' / 'main.c', UP / 'runtime' / 'platform' / 'udp.c']
INCLUDE = [f'-I{d}' for d in (ROOT / 'src', UP / 'runtime', UP / 'deps/mbedtls', UP / 'deps/mbedtls/pristine/include')]


def build(name, sources, extra=(), linux=None, libs=()):
    cc = os.environ.get('XCX_CLANG') or shutil.which('clang')
    if not cc:
        sys.exit('no clang: put it on PATH or set XCX_CLANG')
    windows = os.name == 'nt' and not linux
    target = ['--target=x86_64-linux-gnu', f'--sysroot={linux}'] if linux else []
    work = ROOT / 'build' / 'work' / (name + ('-linux' if linux else ''))
    work.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PATH=str(Path(cc).parent) + os.pathsep + os.environ.get('PATH', ''))
    library = sorted((UP / 'deps/mbedtls/pristine/library').glob('*.c'))

    def one(src):
        obj = work / (src.stem + '.o')
        flags = ['-w'] if src in library else WARN
        subprocess.run([cc, *target, '-std=gnu11', '-O2', '-g', *flags, *extra, *INCLUDE, '-c', str(src), '-o', str(obj)],
                       check=True, env=env)
        return str(obj)

    with ThreadPoolExecutor(os.cpu_count() or 1) as pool:
        objects = list(pool.map(one, [*sources, *library]))
    out = ROOT / 'build' / (name + ('.exe' if windows else '-linux' if linux else ''))
    link = ['-fuse-ld=lld'] if linux else []
    libs = [*libs, *(['-lws2_32', '-lbcrypt'] if windows else [])]
    subprocess.run([cc, *target, *link, *extra, *objects, '-o', str(out), *libs], check=True, env=env)
    return out


def main():
    ap = argparse.ArgumentParser(description='Builds the relay server and its tests.')
    ap.add_argument('--test', action='store_true')
    ap.add_argument('--release', metavar='VERSION')
    ap.add_argument('--linux', metavar='SYSROOT')
    a = ap.parse_args()
    if a.release and (a.linux or not re.fullmatch(r'\d+\.\d+\.\d+', a.release)):
        sys.exit('--release takes a version like 1.2.3, and not together with --linux')
    upstream.check()
    extra = [f'-DRELAY_VERSION="{a.release}"', '-s', '-Wno-unused-command-line-argument'] if a.release else ()
    server = build('coop-relay', [*SERVER, *CORE], linux=a.linux, extra=extra)
    print(server)
    if a.test or a.release:
        socket_check = build('udp_check', [ROOT / 'tests' / 'udp_check.c', UP / 'runtime/platform/udp.c', *CORE],
                             linux=a.linux)
        check = build('relay_check', [ROOT / 'tests' / 'relay_check.c', *CORE], linux=a.linux)
        if a.linux:
            print(check, socket_check, memory_checked(a.linux), sep='\n')
            return
        for args in ([], ['measure']):
            r = subprocess.run([str(check), *args])
            if r.returncode:
                sys.exit(f'the tests failed ({r.returncode})')
        over_sockets(server, socket_check)
    if a.release:
        print(pack(server, a.release))


def pack(server, version):
    """What somebody needs to run the server, in one folder. The names have no version in them, so that the hosting
    guide can link to the newest."""
    said = subprocess.run([str(server), '--version'], capture_output=True, text=True).stdout.strip()
    if said != f'coop-relay {version}':
        sys.exit(f'the server says it is {said!r}')
    windows = os.name == 'nt'
    page = f'https://github.com/TechnoOerba/xcx-coop-relay/blob/v{version}'
    readme = (f'Co-op relay {version}, a server for co-op rooms of xcx-recomp.\n\n'
              f'How to run it: {page}/docs/hosting.md\nIts settings:  {page}/README.md#settings\n\n'
              'The folder licenses has the license of the server and those of the parts it is built from.\n')
    files = [(server.name, server.read_bytes()), ('README.txt', readme.encode())]
    files += [(f'deploy/{f.name}', f.read_bytes()) for f in sorted((ROOT / 'deploy').iterdir())]
    files += [('licenses/coop-relay.txt', (ROOT / 'LICENSE').read_bytes()),
              ('licenses/xcx-recomp.txt', (UP / 'LICENSE').read_bytes()),
              ('licenses/mbedtls.txt', (UP / 'deps/mbedtls/LICENSE').read_bytes())]
    dist = ROOT / 'dist'
    dist.mkdir(exist_ok=True)
    if windows:
        out = dist / 'coop-relay-windows-x86_64.zip'
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
            for name, data in files:
                z.writestr(f'coop-relay/{name}', data)
        return out
    out = dist / f'coop-relay-linux-{platform.machine()}.tar.gz'
    with tarfile.open(out, 'w:gz') as t:
        for name, data in files:
            info = tarfile.TarInfo(f'coop-relay/{name}')
            info.size, info.mode = len(data), 0o755 if name == server.name else 0o644
            t.addfile(info, io.BytesIO(data))
    return out


def memory_checked(linux):
    """The tests for Linux with AddressSanitizer: clang's checks, with the runtime of the GCC in that system."""
    runtime = next(Path(linux).glob('usr/lib/gcc/x86_64-linux-gnu/*/libasan.a'))
    return build('relay_asan', [ROOT / 'tests' / 'relay_check.c', *CORE], linux=linux,
                 extra=['-fsanitize=address', '-fno-omit-frame-pointer'],
                 libs=['-fno-sanitize=address', '-rdynamic', '-Wl,--whole-archive', str(runtime), '-Wl,--no-whole-archive',
                       '-lpthread', '-ldl', '-lrt', '-lm', '-lstdc++', '-lgcc_s'])


def over_sockets(server, check):
    """The server itself, on 127.0.0.1 only."""
    conf = ROOT / 'build' / 'test.conf'
    conf.write_text('# made by the tests\nlisten = 127.0.0.1\nport = 0\nkey = a key for the tests\n'
                    'log_seconds = 1\nroom_kilobytes_per_second = 1000000\nall_kilobytes_per_second = 1000000\n')
    bad = ROOT / 'build' / 'bad.conf'
    for key in ('short', 'longenough # a comment', '# put the key here', 'x' * 600):
        bad.write_text(f'port = 1\nkey = {key}\n')
        r = subprocess.run([str(server), str(bad)], capture_output=True, text=True, timeout=10)
        if r.returncode != 2 or 'line 2' not in r.stderr or key in r.stderr:
            sys.exit(f'a bad settings file: {r.returncode} {r.stderr}')
    p = subprocess.Popen([str(server), str(conf)], stdout=subprocess.PIPE, text=True)
    try:
        port = re.search(r'port (\d+)', p.stdout.readline())[1]
        r = subprocess.run([str(check), port], timeout=60)
    finally:
        p.terminate()
        log = p.communicate()[0]
    if r.returncode or 'rooms 1 links 2' not in log or 'a key for' in log or 'R00M' in log:
        sys.exit(f'the tests over sockets failed ({r.returncode})\n{log}')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError:
        sys.exit('the build failed')
