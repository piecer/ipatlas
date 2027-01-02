"""Explicit account database provisioning and direct TLS service. No web bootstrap."""
import argparse
import getpass
import os
import sys
import warnings
from pathlib import Path
from uuid import uuid4

import psycopg

from auth import ADMIN_GROUP, IDENTIFIER
from auth.accounts import audit, replace_password
from auth.policy import resolve

MIGRATION = Path(__file__).resolve().parents[1] / 'db' / '016_accounts.sql'


def _environment(db, local):
    synthetic, pilot, rehearsal, pools = db.execute('''SELECT
        to_regclass('ipam_demo.v2_marker') IS NOT NULL,
        to_regclass('ipam_demo.read_pilot') IS NOT NULL,
        to_regclass('ipam_demo.cutover') IS NOT NULL,
        to_regclass('ipam.pool_leaf') IS NOT NULL''').fetchone()
    if (not pools or pilot or rehearsal or synthetic != local
            or (os.environ.get('IPAM_DISPOSABLE') == 'yes') != local):
        raise RuntimeError('unexpected database profile')
    if local and db.execute('SELECT synthetic FROM ipam_demo.v2_marker').fetchall() != [(True,)]:
        raise RuntimeError('missing synthetic marker')


def install(db, *, local=False):
    """Explicit migration only; never silently repair a partial auth store."""
    with db.transaction():
        _environment(db, local)
        db.execute('SELECT revision FROM ipam.access_state FOR UPDATE')
        if db.execute("SELECT 1 FROM pg_class WHERE relnamespace='ipam'::regnamespace AND left(relname,6)='login_'").fetchone():
            raise RuntimeError('account objects already present')
        db.execute(MIGRATION.read_text(encoding='utf-8'))
        db.execute('INSERT INTO ipam.login_profile(version,local_only) VALUES (1,%s)', (local,))


def _profile(db, local):
    _environment(db, local)
    if db.execute('SELECT version,local_only FROM ipam.login_profile').fetchall() != [(1, local)]:
        raise RuntimeError('wrong account schema or deployment mode')


def ready(db, *, local=False):
    _profile(db, local)
    actor = resolve(db, 'access')
    if not actor or 'manage_access' not in actor.actions or db.execute(
            "SELECT 1 FROM ipam.login_user WHERE subject='access' AND NOT must_change").fetchone() is None:
        raise RuntimeError('bootstrap required')
    # Do not start a partially upgraded account server or auto-migrate on login.
    db.execute('SELECT deleted_at FROM ipam.access_user LIMIT 0')
    db.execute('SELECT deleted_at FROM ipam.department LIMIT 0')
    db.execute('SELECT deleted_at FROM ipam.vrf LIMIT 0')
    db.execute('SELECT vrf,id,kind,name,local_cidr,enabled,origin,scope_id,version,sealed FROM ipam.probe LIMIT 0')
    db.execute('''SELECT vrf,id,kind,actor,op,at,request_id,reason,token_changed,before_data,after_data
                  FROM ipam.probe_audit LIMIT 0''')
    db.execute('SELECT verifier,must_change,revision FROM ipam.login_user LIMIT 0')
    db.execute('SELECT id,subject,digest,issued_at,last_seen,idle_at,expires_at FROM ipam.login_session LIMIT 0')
    db.execute('SELECT id,at,request_id,action,outcome,actor,target FROM ipam.login_audit LIMIT 0')
    db.execute('SELECT attempt_id,username_hash,source_hash,reserved_at,pending FROM ipam.login_attempt LIMIT 0')


def bootstrap(db, password, *, local=False):
    from auth.passwords import encode

    with db.transaction():
        _profile(db, local)
        existing = resolve(db, 'access', edit=True)
        if db.execute('SELECT FROM ipam.login_user LIMIT 1').fetchone() is not None:
            raise RuntimeError('already bootstrapped')
        if existing is None:
            db.execute('INSERT INTO ipam.access_group(id,name) VALUES (%s,%s) ON CONFLICT (id) DO NOTHING',
                       (ADMIN_GROUP, '권한 관리 전용'))
            db.execute("INSERT INTO ipam.access_user VALUES ('access','권한 관리자',true)")
            db.execute("INSERT INTO ipam.access_member VALUES ('access',%s)", (ADMIN_GROUP,))
            db.execute('UPDATE ipam.access_state SET revision=revision+1')
        actor = resolve(db, 'access')
        if not actor or 'manage_access' not in actor.actions:
            raise RuntimeError('invalid administrator')
        replace_password(db, actor.subject, encode(password), temporary=False)
        audit(db, uuid4(), 'bootstrap', actor.subject, actor.subject)


def reset(db, subject, password):
    from auth.passwords import encode

    with db.transaction():
        _profile(db, False)
        if not IDENTIFIER.fullmatch(subject) or not resolve(db, subject, edit=True):
            raise RuntimeError('unknown or disabled user')
        replace_password(db, subject, encode(password), temporary=subject != 'access')
        audit(db, uuid4(), 'reset', target=subject)


def prompt():
    if not sys.stdin.isatty():
        raise RuntimeError('interactive terminal required')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        password = getpass.getpass('새 비밀번호 (12~128자): ')
        if password != getpass.getpass('비밀번호 확인: '):
            raise RuntimeError('password mismatch')
        return password


def main():
    from api.inputs import Problem
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    modes.add_parser('install', help='Add login schema to a dedicated IPAtlas database migrated through 015')
    modes.add_parser('bootstrap', help='Set the protected access administrator password once')
    modes.add_parser('reset-password').add_argument('subject')
    serve = modes.add_parser('serve', allow_abbrev=False)
    serve.add_argument('--origin', required=True)
    serve.add_argument('--cert', required=True)
    serve.add_argument('--key', required=True)
    serve.add_argument('--bind', default='127.0.0.1')
    serve.add_argument('--enable-writes', action='store_true')
    serve.add_argument('--probe-dir', type=Path, help='CheckNetwork snapshots and static sites (v1) or gateway policy (v2)')
    serve.add_argument('--single-operator', action='store_true',
                       help='Let access directly manage all active VRFs after a fresh login (requires --enable-writes)')
    args = parser.parse_args()
    if args.mode == 'serve' and args.single_operator and not args.enable_writes:
        parser.error('--single-operator requires --enable-writes')
    if os.environ.get('IPAM_DISPOSABLE') == 'yes':
        parser.error('Use a dedicated, non-demo database')
    if args.mode == 'serve':
        import uvicorn

        from api.live import create_app
        from api.signin import Origin
        origin = Origin(args.origin)
        app = create_app(writes=args.enable_writes, accounts=origin, single_operator=args.single_operator,
                         probe_dir=args.probe_dir)
        uvicorn.run(app, host=args.bind, port=origin.port, ssl_certfile=args.cert, ssl_keyfile=args.key,
                    access_log=False, proxy_headers=False, ws='none')
        return
    try:
        with psycopg.connect() as db:
            if args.mode == 'install':
                install(db)
            elif args.mode == 'bootstrap':
                bootstrap(db, prompt())
            else:
                reset(db, args.subject, prompt())
    except (RuntimeError, Problem, psycopg.Error, getpass.GetPassWarning, EOFError):
        raise SystemExit('계정 작업 실패: 전용 DB·설치 상태·대상 ID·비밀번호 정책을 확인하세요.') from None
    print('계정 작업 완료:', args.mode)


if __name__ == '__main__':
    main()
