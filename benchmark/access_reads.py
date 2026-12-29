"""M1: measure complete HTTPS responses against a disposable account database only."""
import argparse
import json
import signal
import ssl
import subprocess
from contextlib import closing
from ipaddress import IPv4Network
from secrets import token_urlsafe

EDITS = 41
PROFILES = ('small', 'full', 'split')


def check_page(page, revision, remaining):
    """Compare with the fixture, not with the count or cursor reported by the server."""
    expected = remaining[:20]
    cursor = page['next_before']
    if (page['revision'] != revision or [row['revision'] for row in page['items']] != expected
            or (cursor is not None and type(cursor) is not int)
            or cursor != (expected[-1] if len(remaining) > 20 else None)):
        raise ValueError('history gap, duplicate, revision change or wrong continuation')
    return cursor


def check_session(data, scopes):
    grants = [(g['vrf'], g['cidr'], g['group_id'], g['department_code'], g['actions']) for g in data['grants']]
    if (data['subject'] != 'u001' or data['actions'] != ['read', 'request'] or data['vrf_scopes'] != scopes
            or data['vrfs'] != sorted(scopes) or data['pool_vrfs'] != sorted(scopes)
            or grants != [(v, net, 'g001', None, ['read', 'request']) for v, net in scopes.items()]):
        raise ValueError('wrong requester or grant projection')


def _get(browser, path, **params):
    from contracts.check_v2 import validate

    route = '/api/v2/' + path
    reply = browser.client.get(route, params=params, headers=browser.headers | {'Accept-Encoding': 'identity'})
    if (reply.status_code != 200 or reply.headers['cache-control'] != 'no-store'
            or 'content-encoding' in reply.headers or int(reply.headers['content-length']) != len(reply.content)):
        raise ValueError(f'invalid GET response: {path} ({reply.status_code})')
    data = reply.json()
    validate(route, 'get', 200, data)
    return data, len(reply.content)


def _seed(db, scopes, groups, users, departments, grants, roots):
    # The account bootstrap already occupies one user and one group. No host rows.
    with db.cursor() as cur:
        cur.executemany('INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,%s)', list(scopes.items()))
        cur.execute('''INSERT INTO ipam.policy_history(vrf,version,valid_from)
                       SELECT vrf,1,now() FROM ipam.vrf''')
        cur.executemany('INSERT INTO ipam.department(code,name) VALUES (%s,%s)', [(d, '부서 ' + d) for d in departments])
        cur.execute('''INSERT INTO ipam.department_history(code,name,valid_from)
                       SELECT code,name,now() FROM ipam.department''')
        cur.executemany('INSERT INTO ipam.access_group(id,name) VALUES (%s,%s)', [(g, '그룹 ' + g) for g in groups])
        cur.executemany('INSERT INTO ipam.access_user(subject,name,enabled) VALUES (%s,%s,true)',
                        [(u, '사용자 ' + u) for u in users])
        cur.executemany('INSERT INTO ipam.access_member(subject,group_id) VALUES (%s,%s)',
                        [(u, groups[i % len(groups)]) for i, u in enumerate(users)])
        cur.executemany('INSERT INTO ipam.access_grant(group_id,vrf,cidr,actions) VALUES (%s,%s,%s,%s)', grants)
        cur.executemany("INSERT INTO ipam.pool(vrf,cidr,name) VALUES ('v001',%s,'합성 대역')", [(r,) for r in roots])
        cur.executemany('''INSERT INTO ipam.pool_leaf(vrf,root,cidr,state) VALUES ('v001',%s,%s,'FREE')''',
                        [(r, n) for r, leaves in roots.items() for n in leaves])


def _edits(admin):
    revision = admin.api('access')['revision']
    for i in range(1, EDITS + 1):
        receipt = admin.api('access', {'op': 'update_group', 'id': 'g001', 'name': f'변경 {i:02d}',
                                       'parent_id': None, 'revision': revision, 'reason': '합성 이력 확인'})
        revision += 1
        if receipt['revision'] != revision:
            raise ValueError('unexpected edit revision')
    return revision


def _limits(admin, revision):
    extras = [{'op': 'create_group', 'id': 'more', 'name': '추가', 'parent_id': None},
              {'op': 'create_user', 'subject': 'more', 'name': '추가', 'enabled': True, 'groups': ['g001']},
              {'op': 'create_department', 'code': 'MORE', 'name': '추가'},
              {'op': 'create_vrf', 'vrf': 'more', 'scope': '192.0.2.8/32'},
              {'op': 'add_grant', 'group_id': 'g003', 'actions': ['read'], 'department_code': None,
               'vrf': 'v001', 'cidr': '10.0.0.0/8'}]
    for edit in extras:
        result = admin.api('access', edit | {'reason': '합성 상한', 'revision': revision}, status=409)
        if result['code'] != 'POLICY_LIMIT':
            raise ValueError('unexpected policy rejection')
    return len(extras)


def _history(admin, revision):
    pages = []
    params = {}
    remaining = list(range(revision, revision - EDITS, -1))
    while remaining:
        page, size = _get(admin, 'access/history', **params)
        cursor = check_page(page, revision, remaining)
        for item in page['items']:
            index = item['revision'] - revision + EDITS
            before = f'변경 {index - 1:02d}' if index > 1 else '그룹 g001'
            if (item['op'] != 'update_group' or item['target'] != 'g001' or item['before']['name'] != before
                    or item['after']['name'] != f'변경 {index:02d}'):
                raise ValueError('wrong historical values')
        pages.append({'rows': len(page['items']), 'body_bytes': size, 'next_before': cursor})
        params = {'before': cursor}
        remaining = remaining[20:]
    return pages


def _check_pools(pools, scope, roots, departments):
    if (pools['vrf'] != 'v001' or pools['scope'] != scope or pools['policy_version'] != 1
            or pools['departments'] != departments or pools['legacy'] or pools['history'] or pools['next_before']
            or [(p['cidr'], [n['cidr'] for n in p['leaves']]) for p in pools['pools']] != list(roots.items())
            or any(n['state'] != 'FREE' or n['department_code'] is not None or n['registered']
                   or n['assigned'] or n['reserved'] or n['blocked'] for p in pools['pools'] for n in p['leaves'])):
        raise ValueError('wrong sparse pool partition')


def measure(profile):
    import psycopg

    from ops import accounts
    from tests.test_account_tls import tls_material
    from tests.test_accounts import Browser, private_db, server

    if profile not in PROFILES:
        raise ValueError('unknown fixture')
    small = profile == 'small'
    split = profile == 'split'
    scopes = {'v001': '10.0.0.0/8'}
    if not small:
        scopes.update({f'v{i:03d}': '192.0.2.7/32' for i in range(2, 129)})
    visible = dict(list(scopes.items())[:64]) if split else scopes
    groups = [f'g{i:03d}' for i in range(1, 2 if small else 64)]
    users = [f'u{i:03d}' for i in range(1, 2 if small else 128)]
    departments = [f'D{i:03d}' for i in range(1, 3 if small else 257)]
    grants = [('g001', v, net, ['read', 'request']) for v, net in visible.items()]
    if split:
        grants.extend(('g002', v, net, ['approve', 'read']) for v, net in visible.items())
    roots = {f'10.{i}.0.0/17': [str(n) for n in IPv4Network(f'10.{i}.0.0/17').subnets()]
             for i in range(1 if small else 256)}
    with private_db(), tls_material() as tls:
        secret, temporary, password = (token_urlsafe(24) for _ in range(3))
        with psycopg.connect() as db:
            postgres = db.info.server_version
            accounts.install(db)
            accounts.bootstrap(db, secret)
            _seed(db, scopes, groups, users, departments, grants, roots)
            accounts.reset(db, 'u001', temporary)
        context = ssl.create_default_context(cafile=str(tls[0]))
        with (server(tls=tls) as url, closing(Browser(url, verify=context)) as admin,
              closing(Browser(url, verify=context)) as user):
            admin.login('access', secret)
            revision = _edits(admin)
            rejected = 0 if small else _limits(admin, revision)
            user.login('u001', temporary)
            user.api('auth/password', {'current_password': temporary, 'new_password': password})
            user.login('u001', password)
            user.api('access', status=403)
            user.api('access/history', status=403)
            admin.api('pools?vrf=v001', status=403)
            if split:
                user.api('pools?vrf=v065', status=404)
            directory, catalog_bytes = _get(admin, 'access')
            session, session_bytes = _get(user, 'session')
            pools, pool_bytes = _get(user, 'pools', vrf='v001')
            if (directory['revision'] != revision or session['revision'] != revision
                    or directory['vrf_scopes'] != scopes or directory['pool_versions'] != dict.fromkeys(scopes, 1)
                    or [g['id'] for g in directory['groups']] != ['access-admin', *groups]
                    or [u['subject'] for u in directory['users']] != ['access', *users]
                    or [u['subject'] for u in directory['logins']] != users
                    or [d['code'] for d in directory['departments']] != departments
                    or any(g['department_code'] is not None for g in directory['grants'])
                    or [(g['group_id'], g['vrf'], g['cidr'], g['actions']) for g in directory['grants']] != grants
                    or [e['revision'] for e in directory['audit']] != list(range(revision, revision - 20, -1))):
                raise ValueError('wrong directory projection')
            check_session(session, visible)
            _check_pools(pools, scopes['v001'], roots, directory['departments'])
            keys = ('vrfs', 'groups', 'users', 'grants', 'departments', 'logins', 'audit')
            return {'postgres': postgres, 'directory_rows': {key: len(directory[key]) for key in keys},
                    'visible_vrfs': len(session['vrfs']), 'roots': len(pools['pools']),
                    'leaves': sum(len(p['leaves']) for p in pools['pools']),
                    'body_bytes': {'access': catalog_bytes, 'session': session_bytes, 'pools': pool_bytes},
                    'history': _history(admin, revision), 'policy_limit_rejections': rejected}


def main(argv=None):
    import httpx
    import psycopg
    from jsonschema.exceptions import ValidationError

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.parse_args(argv)
    if not __debug__:
        parser.error('Do not disable Python assertions')
    try:
        cases = {p: measure(p) for p in PROFILES}
    except (AssertionError, KeyError, OSError, RuntimeError, TypeError, ValueError, ValidationError,
            httpx.HTTPError, psycopg.Error, subprocess.SubprocessError) as exc:
        # Never publish partial results or authentication/connection details.
        print(json.dumps({'complete': False, 'errors': 1, 'failure': type(exc).__name__}))
        return 1
    print(json.dumps({'profile': 'synthetic-https', 'complete': True, 'errors': 0, 'cases': cases}, indent=2))
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
