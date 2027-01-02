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
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
IMAGE = 'postgres:17-alpine@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67'
MIGRATIONS = ('db/001_init.sql', 'commands/002_assign.sql', 'db/003_history.sql',
              'db/004_observation.sql', 'db/005_read.sql', 'db/006_projections.sql',
              'db/007_changes.sql', 'db/008_access.sql', 'db/009_feed.sql', 'db/010_lifecycle.sql',
              'db/011_exports.sql', 'db/012_bounded_reads.sql', 'db/013_bulk.sql', 'db/014_regions.sql',
              'db/015_pools.sql',
              # Account login (016) and operator audit (017) are separate opt-ins.
              'db/018_evidence_replay.sql', 'db/019_bulk_replay.sql',
              'db/020_mixed_replay.sql', 'db/021_bulk_mixed_replay.sql', 'db/022_inventory_replay.sql',
              'db/023_change_inbox.sql', 'db/024_export_jobs.sql',
              # 025 and its 027 upgrade are optional observation handoffs.
              'db/026_vrf_networks.sql', 'db/028_flexible_ipv4.sql', 'db/029_directory_lifecycle.sql',
              'db/030_vrf_retirement.sql', 'db/031_wide_exports.sql', 'db/032_probe_registry.sql')


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True, timeout=180).strip()


@contextmanager
def private_engine():
    """CLI boundary for S4: pin local Docker and discard inherited endpoints."""
    from ops.recovery import _docker

    prefixes = ('PG', 'IPAM_', 'IPATLAS_', 'DOCKER_')
    saved = {k: v for k, v in os.environ.items() if k.startswith(prefixes)}
    try:
        for key in saved:
            del os.environ[key]
        os.environ['DOCKER_HOST'] = 'unix:///var/run/docker.sock'
        _docker('image', 'inspect', '--format', '{{.Id}}', IMAGE)
        yield
    finally:
        for key in list(os.environ):
            if key.startswith(prefixes):
                del os.environ[key]
        os.environ.update(saved)


_OWNERSHIP = ('[{{json .Id}},{{json .Name}},{{json (index .Config.Labels "org.ipatlas.run")}},'
              '{{json .Config.Image}},{{json .HostConfig.NetworkMode}},{{json .Mounts}}]')


def _check_owner(cid, token, sock):
    if not re.fullmatch('[0-9a-f]{64}', cid):
        raise RuntimeError('missing or ambiguous private container identity')
    metadata = json.loads(docker('inspect', '--type=container', '--format', _OWNERSHIP, cid))
    identity, name, label, image, network, mounts = metadata
    binds = [m for m in mounts if m['Type'] == 'bind']
    if (identity != cid or label != token or name != '/ipatlas-' + token or image != IMAGE
            or network != 'none' or len(binds) != 1 or binds[0].get('Source') != str(sock)
            or binds[0].get('Destination') != '/var/run/postgresql' or binds[0].get('RW') is not True):
        raise RuntimeError('private container ownership mismatch')


def _cleanup(cid, token, sock):
    # The daemon may have created the container even if the CLI was interrupted
    # before returning its ID. The label is discovery only, not deletion authority.
    if cid is None:
        for attempt in range(4):
            if attempt:
                time.sleep(0.25)
            cid = docker('ps', '-aq', '--no-trunc', '--filter', 'label=org.ipatlas.run=' + token)
            if cid:
                break
        else:
            return
    _check_owner(cid, token, sock)
    try:
        docker('stop', '-t', '10', cid)
    finally:
        docker('rm', '-fv', cid)


@contextmanager
def private_postgres():
    with tempfile.TemporaryDirectory(prefix='ipa-') as path:
        sock = Path(path).resolve() / 'pg'
        if len(os.fsencode(sock / '.s.PGSQL.5432')) >= 104:
            raise RuntimeError('TMPDIR too long for a private PostgreSQL Unix socket')
        # Keep the bind owned by the runner: after a hard stop PostgreSQL can
        # leave its socket and lock in this sticky directory. The image's root
        # entrypoint would chown it, preventing TemporaryDirectory cleanup.
        sock.mkdir(mode=0o700)
        sock.chmod(0o1770)  # Only this child is shared; the parent stays private.
        config = {'PGHOST': str(sock), 'PGPORT': '5432', 'PGUSER': 'postgres',
                  'PGDATABASE': 'ipatlas', 'IPAM_DISPOSABLE': 'yes'}
        token = uuid4().hex
        cid = None
        try:
            # Register cleanup before the first side effect. Never start by name.
            reply = docker('create', '--name', 'ipatlas-' + token, '--label', 'org.ipatlas.run=' + token,
                           '--user', 'postgres', '--group-add', str(sock.stat().st_gid),
                           '--network=none', '--env', 'POSTGRES_HOST_AUTH_METHOD=trust',
                           '--env', 'POSTGRES_DB=ipatlas', '--mount',
                           f'type=bind,src={sock},dst=/var/run/postgresql', IMAGE,
                           '-c', 'listen_addresses=', '-c', 'timezone=UTC')
            if not re.fullmatch('[0-9a-f]{64}', reply):
                raise RuntimeError('Missing container identity')
            cid = reply
            _check_owner(cid, token, sock)
            docker('start', cid)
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
            _cleanup(cid, token, sock)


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


def check(config, browser, shard=None):
    python = sys.executable
    if shard in (None, 'core'):
        run(config, python, '-m', 'contracts.check')
        run(config, python, '-m', 'contracts.check_v2')
        run(config, 'createdb', 'legacy')
        legacy = dict(config, PGDATABASE='legacy')
        install(legacy, ('db/001_init.sql', 'db/smoke.sql', 'commands/002_assign.sql'))
        run(legacy, python, '-m', 'api.pg_sample')
        run(legacy, python, 'commands/test_assign.py')
        run(legacy, python, 'scale/check_map.py')
    suite = ('unittest', 'discover', '-v') if shard is None else ('ops.check_shard', shard)
    run(dict(config, IPATLAS_TEST_DOCKER='yes', IPATLAS_LIVE_TEST='yes'), python, '-m', *suite)
    if browser:
        check_browser(config)


def check_browser(config):
    python = sys.executable
    run(config, python, 'tests/portal_browser.py')
    run(config, python, '-m', 'unittest', '-v', 'tests.followup_view')
    run(config, python, '-m', 'unittest', '-v', 'tests.pool_tree_view')
    run(config, python, '-m', 'tests.pools_browser')
    run(config, python, '-m', 'tests.practice_browser')
    run(config, python, '-m', 'tests.small_demo_browser')
    run(config, python, '-m', 'unittest', '-v', 'tests.login_view', 'tests.account_view', 'tests.probe_settings_view')
    run(config, python, '-m', 'tests.accounts_browser')
    run(config, python, '-m', 'tests.single_operator_browser')
    run(config, python, '-m', 'tests.manual_return_browser')
    run(config, python, '-m', 'tests.export_transport_browser')
    # Discovery or the fixtures above can outlast the 300s seed window. Keep the
    # live browser journeys on one fresh ledger without extending stale evidence.
    run(config, 'createdb', 'portal_check')
    config = dict(config, PGDATABASE='portal_check')
    install(config)
    run(config, python, '-m', 'ops.seed')
    run(config, python, '-m', 'projections.worker')
    run(config, python, '-m', 'ops.browser_test')
    run(config, python, 'tests/access_console.py')
    run(config, python, 'tests/operations_console.py')
    run(config, python, '-m', 'tests.access_browser')
    run(config, python, '-m', 'tests.s3_browser')


def demo_server(config, args):
    pilot = args.mode == 'pilot'
    flags = ['--pilot', args.subject] if pilot else (['--enable-writes'] if args.enable_writes else [])
    if not pilot and args.practice:
        flags.append('--practice')
        if args.quick_apply:
            flags.append('--quick-apply')
    if not pilot and args.accounts:
        run(config, sys.executable, '-m', 'ops.local_accounts')
        flags.append('--local-accounts')
        if args.single_operator:
            flags.append('--single-operator')
    if not pilot and args.read_workers > 1:
        flags.extend(['--read-workers', str(args.read_workers)])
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
    from ops.check_shard import SHARDS

    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    demo = sub.add_parser('demo', allow_abbrev=False)
    demo.add_argument('--port', type=int, default=18766)
    demo.add_argument('--enable-writes', action='store_true')
    demo.add_argument('--read-workers', type=int, choices=range(1, 9), default=1)
    demo.add_argument('--integrated', action='store_true', help='Run the four-VRF file-backed synthetic profile')
    demo.add_argument('--accounts', action='store_true', help='Interactive account login instead of the demo picker')
    demo.add_argument('--single-operator', action='store_true',
                      help='One access login for setup and direct changes; enables integrated writable account demo')
    demo.add_argument('--practice', action='store_true',
                      help='Guided single-browser verification with writes on disposable four-VRF data')
    demo.add_argument('--quick-apply', action='store_true',
                      help='Offer one-step changes after preview for the demo manager (requires --practice)')
    small = sub.add_parser('small-site', allow_abbrev=False, help='Disposable 10-user, ten-/24 office on loopback')
    small.add_argument('--port', type=int, default=18772)
    small.add_argument('--no-monitoring', action='store_true', help='No simulated coverage on any block')
    small.set_defaults(enable_writes=True, practice=False, accounts=False, read_workers=1)
    pilot = sub.add_parser('pilot', help='S2 read-only core pilot with synthetic SSO')
    pilot.add_argument('--port', type=int, default=18767)
    pilot.add_argument('--subject', choices=('soc', 'security'), default='soc')
    pilot.add_argument('--outage', action='store_true', help='Keep the pilot source offline')
    pilot.add_argument('--check', action='store_true', help='Exercise the outage and delayed recovery, then exit')
    pilot.add_argument('--browser', action='store_true', help='Check both SSO identities in Chromium with --check')
    checks = sub.add_parser('check').add_mutually_exclusive_group()
    checks.add_argument('--browser', action='store_true', help='Run the full suite including browser checks')
    checks.add_argument('--only-browser', action='store_true', help='Run just the browser portion of check --browser')
    checks.add_argument('--shard', choices=SHARDS, help='Run one CI partition of the non-browser checks')
    sub.add_parser('integrate', help='Verify the four-VRF synthetic profile').add_argument('--browser', action='store_true')
    args = parser.parse_args()
    if args.mode == 'demo' and args.single_operator:
        if args.practice or args.quick_apply or args.read_workers != 1:
            parser.error('--single-operator requires a standalone account demo without practice or parallel readers')
        args.accounts = args.integrated = args.enable_writes = True
    if args.mode == 'demo' and args.quick_apply and not args.practice:
        parser.error('--quick-apply requires --practice')
    if args.mode == 'demo' and args.practice:
        if args.accounts or args.read_workers != 1:
            parser.error('practice cannot use account login or parallel readers')
        # The integrated feed covers new allocations, not just the initial /24.
        args.integrated = args.enable_writes = True
    if args.mode == 'demo' and (args.enable_writes or args.accounts) and args.read_workers != 1:
        parser.error('parallel readers are read-only and cannot use account login')
    if not __debug__ or os.environ.get('PYTHONOPTIMIZE'):
        parser.error('Do not disable Python assertions')
    if args.mode == 'pilot' and (args.browser and not args.check or args.outage and args.check):
        parser.error('use --browser only with --check, --outage only without --check')
    if args.mode == 'small-site' and not 1024 <= args.port <= 65535:
        parser.error('small-site requires an unprivileged port (1024..65535)')
    serving = args.mode in ('demo', 'small-site') or (args.mode == 'pilot' and not args.check)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        if args.mode == 'small-site':
            from ops.small_demo import seed

            with private_engine(), private_postgres() as config:
                install(config)
                seed(config, monitoring=not args.no_monitoring)
                print('합성 데이터 · 종료 시 초기화 · 외부 수집 없음', flush=True)
                return demo_server(config, args)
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
                if args.only_browser:
                    return check_browser(config)
                check(config, args.browser, args.shard)
            elif args.mode == 'integrate':
                run({**config, 'IPATLAS_MIXED_TEST': 'yes'}, sys.executable, '-m', 'unittest',
                    'tests.test_synthetic', 'tests.test_dense_reads.ReadPlan',
                    'tests.test_followup_seed', 'tests.test_followup.FollowupHistory', '-v')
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
