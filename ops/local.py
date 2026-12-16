"""One private PostgreSQL per invocation. No published port, host DSN or shared volume."""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = 'postgres:17-alpine@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67'
MIGRATIONS = ('db/001_init.sql', 'commands/002_assign.sql', 'db/003_history.sql',
              'db/004_observation.sql', 'db/005_read.sql', 'db/006_projections.sql',
              'db/007_changes.sql', 'db/008_access.sql', 'db/009_feed.sql', 'db/010_lifecycle.sql',
              'db/011_exports.sql')


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=180).strip()


@contextmanager
def private_postgres():
    with tempfile.TemporaryDirectory(prefix='ipa-') as path:
        sock = Path(path).resolve() / 'pg'
        if len(os.fsencode(sock / '.s.PGSQL.5432')) >= 104:
            raise RuntimeError('TMPDIR too long for a private PostgreSQL Unix socket')
        sock.mkdir()
        config = {'PGHOST': str(sock), 'PGPORT': '5432', 'PGUSER': 'postgres',
                  'PGDATABASE': 'ipatlas', 'IPAM_DISPOSABLE': 'yes'}
        # trust is confined to this new private directory and the isolated container.
        cid = docker('run', '-d', '--network=none', '--env', 'POSTGRES_HOST_AUTH_METHOD=trust',
                     '--env', 'POSTGRES_DB=ipatlas', '--mount',
                     f'type=bind,src={sock},dst=/var/run/postgresql', IMAGE,
                     '-c', 'listen_addresses=', '-c', 'timezone=UTC')
        if not re.fullmatch('[0-9a-f]{64}', cid):
            raise RuntimeError('Missing container identity')
        try:
            # initdb temporarily accepts local connections too. Wait for PID 1 to
            # exec the final postgres, not just the first successful pg_isready.
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if docker('inspect', '--format', '{{.State.Running}}', cid) != 'true':
                    raise RuntimeError('PostgreSQL stopped during initialization')
                if docker('exec', cid, 'cat', '/proc/1/comm') == 'postgres':
                    ready = subprocess.run(['docker', 'exec', cid, 'pg_isready', '-q', '-U',
                                            'postgres', '-d', 'ipatlas'], timeout=8, check=False)
                    if ready.returncode == 0:
                        break
                time.sleep(0.2)
            else:
                raise RuntimeError('PostgreSQL readiness timeout')
            yield {**config, 'IPATLAS_PRIVATE_CID': cid}
        finally:
            try:
                docker('stop', '-t', '10', cid)
            finally:
                docker('rm', '-fv', cid)


def environment(config):
    # In particular, an inherited PGHOSTADDR or PGSERVICE must not defeat PGHOST.
    clean = {k: v for k, v in os.environ.items() if not k.startswith(('PG', 'IPAM_', 'IPATLAS_'))}
    if 'IPATLAS_CHROMIUM' in os.environ:
        clean['IPATLAS_CHROMIUM'] = os.environ['IPATLAS_CHROMIUM']
    return {**clean, **config}


def run(config, *args):
    subprocess.run(args, cwd=ROOT, env=environment(config), check=True)


def install(config, files=MIGRATIONS):
    if not all((ROOT / file).is_file() for file in files):
        raise RuntimeError('Missing SQL migration')
    run(config, 'psql', '-Xq', '-v', 'ON_ERROR_STOP=1', *(s for file in files for s in ('-f', file)))


def check(config, browser):
    python = sys.executable
    run(config, python, '-m', 'contracts.check')
    run(config, python, '-m', 'contracts.check_v2')
    run(config, 'createdb', 'legacy')
    legacy = dict(config, PGDATABASE='legacy')
    install(legacy, ('db/001_init.sql', 'db/smoke.sql', 'commands/002_assign.sql'))
    run(legacy, python, '-m', 'api.pg_sample')
    run(legacy, python, 'commands/test_assign.py')
    run(legacy, python, 'scale/check_map.py')
    run(dict(config, IPATLAS_TEST_DOCKER='yes', IPATLAS_LIVE_TEST='yes'),
        python, '-m', 'unittest', 'discover', '-v')
    if browser:
        run(config, python, 'tests/portal_browser.py')
        run(config, python, '-m', 'ops.browser_test')
        run(config, python, 'tests/access_console.py')
        run(config, python, 'tests/operations_console.py')
        run(config, python, '-m', 'tests.access_browser')
        run(config, python, '-m', 'tests.s3_browser')


def demo_server(config, args):
    pilot = args.mode == 'pilot'
    flags = ['--pilot', args.subject] if pilot else (['--enable-writes'] if args.enable_writes else [])
    command = [sys.executable, '-m', 'api.live', '--port', str(args.port), *flags]
    with subprocess.Popen(command, cwd=ROOT, env=environment(config)) as server:
        try:
            while server.poll() is None:
                try:
                    server.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    if pilot:
                        run(config, sys.executable, '-m', 'ops.pilot', 'sync' if args.outage else 'pulse')
                    else:
                        run(config, sys.executable, '-m', 'ops.simulation')
            if server.returncode:
                raise SystemExit(server.returncode)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()


def pilot_profile(config, args):
    with tempfile.TemporaryDirectory(prefix='atlas-feed-') as directory:
        env = {**config, 'IPATLAS_PILOT_FEED': str(Path(directory) / 'source.sqlite')}
        mode = 'init' if args.check else ('outage' if args.outage else 'demo')
        run(env, sys.executable, '-m', 'ops.pilot', mode)
        if not args.check:
            return demo_server(env, args)
        run({**env, 'IPATLAS_PILOT_TEST': 'yes'}, sys.executable, '-m', 'unittest', '-v', 'tests.test_pilot_profile')
        if args.browser:
            run(env, sys.executable, '-m', 'tests.pilot_browser')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    demo = sub.add_parser('demo')
    demo.add_argument('--port', type=int, default=18766)
    demo.add_argument('--enable-writes', action='store_true')
    demo.add_argument('--integrated', action='store_true', help='Run the four-VRF file-backed synthetic profile')
    pilot = sub.add_parser('pilot', help='S2 read-only core pilot with synthetic SSO')
    pilot.add_argument('--port', type=int, default=18767)
    pilot.add_argument('--subject', choices=('soc', 'security'), default='soc')
    pilot.add_argument('--outage', action='store_true', help='Keep the pilot source offline')
    pilot.add_argument('--check', action='store_true', help='Exercise the outage and delayed recovery, then exit')
    pilot.add_argument('--browser', action='store_true', help='Check both SSO identities in Chromium with --check')
    sub.add_parser('check').add_argument('--browser', action='store_true')
    sub.add_parser('integrate', help='Verify the four-VRF synthetic profile').add_argument('--browser', action='store_true')
    args = parser.parse_args()
    if not __debug__ or os.environ.get('PYTHONOPTIMIZE'):
        parser.error('Do not disable Python assertions')
    if args.mode == 'pilot' and (args.browser and not args.check or args.outage and args.check):
        parser.error('use --browser only with --check, --outage only without --check')
    serving = args.mode == 'demo' or (args.mode == 'pilot' and not args.check)
    if serving:
        signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        with private_postgres() as config:
            install(config)
            if args.mode == 'pilot':
                return pilot_profile(config, args)
            if args.mode == 'integrate' or (args.mode == 'demo' and args.integrated):
                run(config, sys.executable, '-m', 'ops.mixed')
            else:
                run(config, sys.executable, '-m', 'ops.seed')
                run(config, sys.executable, '-m', 'projections.worker')
            if args.mode == 'check':
                check(config, args.browser)
            elif args.mode == 'integrate':
                run({**config, 'IPATLAS_MIXED_TEST': 'yes'}, sys.executable, '-m', 'unittest',
                    'tests.test_synthetic', '-v')
                run(config, sys.executable, '-m', 'ops.exercise', *(['--browser'] if args.browser else []))
                run({**config, 'IPATLAS_LIVE_TEST': 'yes'}, sys.executable, '-m', 'unittest',
                    'tests.test_s3_http', '-v')
                run(config, sys.executable, '-m', 'ops.simulation')
                if args.browser:
                    run(config, sys.executable, '-m', 'tests.access_browser')
                    run(config, sys.executable, '-m', 'tests.s3_browser')
                from ops.recovery import verify_restore

                print(json.dumps({'restore': verify_restore(config)}, sort_keys=True))
            else:
                demo_server(config, args)
    except KeyboardInterrupt:
        if not serving:
            raise


if __name__ == '__main__':
    main()
