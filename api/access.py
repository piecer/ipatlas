"""Bounded group directory and one-operation policy edits under the access_state lock."""
import re
from ipaddress import IPv4Network

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from auth import ADMIN_GROUP, DATA_ACTIONS, IDENTIFIER, Group, ancestors

from .inputs import Problem, check_keys, network
from .inventory import utc

FIELDS = {
    'create_vrf': {'vrf', 'scope'}, 'create_department': {'code', 'name'},
    'expand_vrf': {'vrf', 'scope', 'policy_version'},
    'create_pool': {'vrf', 'cidr', 'name', 'ticket', 'policy_version'},
    'create_group': {'id', 'name', 'parent_id'}, 'update_group': {'id', 'name', 'parent_id'},
    'delete_group': {'id'},
    'create_user': {'subject', 'name', 'enabled', 'groups'},
    'update_user': {'subject', 'name', 'enabled', 'groups'},
    'add_grant': {'group_id', 'vrf', 'cidr', 'department_code', 'actions'},
    'revoke_grant': {'id'},
}


def session(actor, writes, integrated, timestamp):
    scopes = {v: cidr for v, cidr in actor.vrf_scopes if v in actor.vrfs}
    if scopes.keys() != set(actor.vrfs) or any(
            not IPv4Network(g.cidr).subnet_of(IPv4Network(scopes[g.vrf])) for g in actor.grants):
        raise Problem(503, 'UNAVAILABLE')
    info = dict(as_of=timestamp, subject=actor.subject, name=actor.name, revision=actor.revision,
                actions=sorted(actor.actions), vrfs=list(actor.vrfs), vrf_scopes=scopes, write_enabled=writes,
                groups=[dict(id=g.id, name=g.name) for g in actor.groups],
                grants=[dict(group_id=g.group_id, group_name=g.group_name, vrf=g.vrf, cidr=g.cidr,
                             department_code=g.department_code, actions=sorted(g.actions)) for g in actor.grants])
    if integrated and ('edge' in actor.vrfs or 'dr' in actor.vrfs):
        info['integrated'] = True
    return info


def catalog(db, writes, *, as_of=None):
    with db.cursor(row_factory=dict_row) as cur:
        # Writes need a fresh clock to include policy versions just created in this transaction.
        result = cur.execute('''SELECT revision, COALESCE(%s::timestamptz, clock_timestamp()) AS as_of
                                FROM ipam.access_state''', (as_of,)).fetchone()
        result['as_of'] = utc(result['as_of'])
        result['write_enabled'] = writes
        result['groups'] = cur.execute('''SELECT id,name,parent_id,id=%s AS protected
                                         FROM ipam.access_group ORDER BY id LIMIT 65''', (ADMIN_GROUP,)).fetchall()
        result['users'] = cur.execute('''SELECT subject, name, enabled,
               ARRAY(SELECT group_id FROM ipam.access_member WHERE subject=u.subject ORDER BY group_id) AS groups
               FROM ipam.access_user u ORDER BY subject LIMIT 129''').fetchall()
        result['grants'] = cur.execute('''SELECT id,group_id,vrf,cidr::text,department_code,actions
                                       FROM ipam.access_grant ORDER BY id LIMIT 129''').fetchall()
        # Grants cannot reveal a missing ungranted VRF. Keep the visibility check
        # in the same statement, even when the role sees no rows at all.
        rows = cur.execute('''SELECT visibility.filtered, v.vrf, v.management_cidr
                              FROM (SELECT row_security_active('ipam.vrf') AS filtered) visibility
                              LEFT JOIN ipam.vrf v ON NOT visibility.filtered
                              ORDER BY v.vrf LIMIT 129''').fetchall()
        if rows[0]['filtered']:
            raise Problem(503, 'UNAVAILABLE')
        scopes = {r['vrf']: r['management_cidr'] for r in rows if r['vrf'] is not None}
        if any(not isinstance(s, IPv4Network) for s in scopes.values()):
            raise Problem(503, 'UNAVAILABLE')
        result['vrfs'] = list(scopes)
        result['vrf_scopes'] = {v: str(net) for v, net in scopes.items()}
        result['departments'] = cur.execute('SELECT code,name FROM ipam.department ORDER BY code LIMIT 257').fetchall()
        result['audit'] = cur.execute('''SELECT revision,actor,op,reason,at,target
                                      FROM ipam.access_audit ORDER BY revision DESC LIMIT 20''').fetchall()
        for event in result['audit']:
            event['at'] = utc(event['at'])
    for key, limit in [('groups', 64), ('users', 128), ('grants', 128), ('vrfs', 128), ('departments', 256)]:
        if len(result[key]) > limit:
            raise Problem(409, 'POLICY_LIMIT')
    if any(g['vrf'] not in scopes or not IPv4Network(g['cidr']).subnet_of(scopes[g['vrf']])
           for g in result['grants']):
        raise Problem(503, 'UNAVAILABLE')
    return result


# The audit stores the object as it was at the time of the edit. Project only
# its public fields, never a live join (IDs can be reused) or arbitrary JSONB.
_SNAPSHOTS = {
    'group': ('id', 'name', 'parent_id', 'protected'),
    'user': ('subject', 'name', 'enabled', 'groups'),
    'grant': ('id', 'group_id', 'vrf', 'cidr', 'department_code', 'actions'),
    'department': ('code', 'name'),
    'vrf': ('vrf', 'policy_version'),
    'pool': ('vrf', 'cidr', 'name', 'ticket', 'policy_version'),
}


def _snapshot(kind, target, stored, *, expansion=False):
    if stored is None:
        return None
    fields = _SNAPSHOTS[kind]
    _check(isinstance(stored, dict) and stored.keys() >= set(fields))
    data = {field: stored[field] for field in fields}
    key = data[fields[0]]
    _check(str(key) == target)
    if 'name' in data:
        _text(data['name'], 60)
    if kind == 'grant':
        _check(type(key) is int and 1 <= key <= 2**53 - 1)
        _identifier(data['group_id'])
        _check(data['group_id'] != ADMIN_GROUP)
        _check(isinstance(data['vrf'], str) and data['vrf'])
        code = data['department_code']
        _check(code is None or (isinstance(code, str) and code))
        _check(isinstance(data['cidr'], str))
        network(data['cidr'])
        _list(data['actions'], len(DATA_ACTIONS))
        _check('read' in data['actions'] and set(data['actions']) <= DATA_ACTIONS)
    elif kind == 'department':
        _check(isinstance(key, str) and re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,31}', key))
    else:
        _identifier(key)
        if kind == 'pool':
            _check(type(data['cidr']) is str)
            network(data['cidr'])
            _text(data['ticket'], 100)
            _check(type(data['policy_version']) is int and 1 <= data['policy_version'] < 2**53)
        elif kind == 'group':
            _check(key != ADMIN_GROUP and data['protected'] is False)
            if data['parent_id'] is not None:
                _identifier(data['parent_id'])
                _check(data['parent_id'] not in (key, ADMIN_GROUP))
        elif kind == 'user':
            _check(key != 'access' and type(data['enabled']) is bool)
            _list(data['groups'], 8)
            for group in data['groups']:
                _identifier(group)
                _check(group != ADMIN_GROUP)
        else:
            version = data['policy_version']
            _check(type(version) is int and 0 <= version < 2**53)
            _check('scope' in stored if expansion else version == 1)
            # Older receipts have no scope. Never invent a historical value.
            if 'scope' in stored:
                _check(type(stored['scope']) is str)
                data['scope'] = str(network(stored['scope']))
    return data


def history(db, actor, params):
    check_keys(params, (), ('before', 'op', 'target'))
    before, op, target = params.get('before'), params.get('op'), params.get('target')
    if before is not None:
        _check(re.fullmatch('[1-9][0-9]{0,15}', before) and int(before) <= 2**53 - 1)
    _check(op is None or op in FIELDS)
    _check(target is None or re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,31}|[1-9][0-9]{0,18}', target))
    at, = db.execute('SELECT clock_timestamp()').fetchone()
    with db.cursor(row_factory=dict_row) as cur:
        rows = cur.execute('''SELECT revision, actor, op, target, reason, at, request_id::text,
                                     before_data, after_data FROM ipam.access_audit
                              WHERE revision < %s AND (%s::text IS NULL OR op = %s)
                                AND (%s::text IS NULL OR target = %s)
                              ORDER BY revision DESC LIMIT 21''',
                           (int(before) if before else actor.revision + 1, op, op, target, target)).fetchall()
    items = rows[:20]
    try:
        for row in items:
            _check(row['op'] in FIELDS and 1 <= row['revision'] <= actor.revision)
            _text(row['reason'], 200)
            verb, kind = row['op'].split('_', 1)
            for side, exists in [('before', verb not in ('create', 'add')), ('after', verb not in ('delete', 'revoke'))]:
                row[side] = _snapshot(kind, row['target'], row.pop(side + '_data'), expansion=verb == 'expand')
                _check((row[side] is not None) == exists)
            _check(row['before'] != row['after'])
            if verb == 'expand':
                old, new = row['before'], row['after']
                _check(new['policy_version'] == old['policy_version'] + 1 and old['scope'] != new['scope']
                       and IPv4Network(old['scope']).subnet_of(IPv4Network(new['scope'])))
            row['at'] = utc(row['at'])
    except Problem as exc:
        # Invalid saved evidence is not a bad query. Do not return a partial page.
        raise Problem(503, 'UNAVAILABLE') from exc
    return {'revision': actor.revision, 'as_of': utc(at), 'items': items,
            'next_before': items[-1]['revision'] if len(rows) > 20 else None}


def pool_versions(db, data):
    """Account setup needs the current policy token, not the address ledger."""
    return dict(db.execute('''SELECT vrf, version FROM ipam.policy_history
                              WHERE vrf=ANY(%s) AND valid_from<=%s AND valid_to IS NULL
                                AND version<=9007199254740991''', (data['vrfs'], data['as_of'])))


def login_status(db, data):
    """Account admin response only, never part of a policy diff or its audit."""
    subjects = [user['subject'] for user in data['users'] if user['subject'] != 'access']
    rows = db.execute('''SELECT u.subject,
               CASE WHEN l.subject IS NULL THEN 'UNISSUED'
                    WHEN l.must_change THEN 'TEMPORARY' ELSE 'SET' END,
               (SELECT count(*) FROM ipam.login_session s WHERE s.subject=u.subject
                  AND s.idle_at > %(at)s::timestamptz AND s.expires_at > %(at)s::timestamptz),
               (SELECT a.at FROM ipam.login_audit a WHERE a.actor=u.subject
                  AND a.action='login' AND a.outcome='success' ORDER BY a.id DESC LIMIT 1)
           FROM ipam.access_user u LEFT JOIN ipam.login_user l USING(subject)
           WHERE u.subject=ANY(%(subjects)s) ORDER BY u.subject''', {'subjects': subjects, 'at': data['as_of']})
    return [{'subject': subject, 'state': state, 'active_sessions': count,
             'last_login_at': utc(last) if last else None} for subject, state, count, last in rows]


def _check(ok):
    if not ok:
        raise Problem()


def _text(value, length):
    _check(type(value) is str and 0 < len(value) <= length and value.strip() == value and value.isprintable())


def _identifier(value):
    _check(type(value) is str and IDENTIFIER.fullmatch(value))


def _list(value, limit):
    _check(type(value) is list and len(value) <= limit and all(type(x) is str for x in value)
           and len(value) == len(set(value)))


def _lookup(rows, key, value):
    return next((r for r in rows if r[key] == value), None)


def _expect(rows, key, value, create, limit):
    if create and len(rows) >= limit:
        raise Problem(409, 'POLICY_LIMIT')
    exists = _lookup(rows, key, value) is not None
    if create and exists:
        raise Problem(409, 'ALREADY_EXISTS')
    if not create and not exists:
        raise Problem(404, 'NOT_FOUND')


def _group(db, data, op, p):
    gid = p['id']
    _identifier(gid)
    if gid == ADMIN_GROUP or p.get('parent_id') == ADMIN_GROUP:
        raise Problem(403, 'PROTECTED_GROUP')
    _expect(data['groups'], 'id', gid, op == 'create_group', 64)
    if op == 'delete_group':
        if (any(g['parent_id'] == gid for g in data['groups']) or any(gid in u['groups'] for u in data['users'])
                or any(g['group_id'] == gid for g in data['grants'])):
            raise Problem(409, 'GROUP_IN_USE')
        db.execute('DELETE FROM ipam.access_group WHERE id=%s', (gid,))
    else:
        _text(p['name'], 60)
        parent = p['parent_id']
        if parent is not None:
            _identifier(parent)
        groups = {g['id']: Group(g['id'], g['name'], g['parent_id']) for g in data['groups']}
        groups[gid] = Group(gid, p['name'], parent)
        try:
            ancestors(groups, groups)  # Include descendants of a moved subtree.
        except ValueError as exc:
            raise Problem() from exc
        if op == 'create_group':
            db.execute('INSERT INTO ipam.access_group(id,name,parent_id) VALUES (%s,%s,%s)', (gid, p['name'], parent))
        else:
            db.execute('UPDATE ipam.access_group SET name=%s,parent_id=%s WHERE id=%s', (p['name'], parent, gid))
    return 'groups', 'id', gid


def _user(db, data, op, p):
    subject = p['subject']
    _identifier(subject)
    _text(p['name'], 60)
    _check(type(p['enabled']) is bool)
    _list(p['groups'], 8)
    if subject == 'access' or ADMIN_GROUP in p['groups']:
        raise Problem(403, 'PROTECTED_GROUP')
    _check(set(p['groups']) <= {g['id'] for g in data['groups']})
    create = op == 'create_user'
    _expect(data['users'], 'subject', subject, create, 128)
    if create:
        db.execute('INSERT INTO ipam.access_user(subject,name,enabled) VALUES (%s,%s,%s)',
                   (subject, p['name'], p['enabled']))
    else:
        db.execute('UPDATE ipam.access_user SET name=%s,enabled=%s WHERE subject=%s',
                   (p['name'], p['enabled'], subject))
        db.execute('DELETE FROM ipam.access_member WHERE subject=%s', (subject,))
    db.execute('INSERT INTO ipam.access_member SELECT %s,unnest(%s::text[])', (subject, p['groups']))
    return 'users', 'subject', subject


def _grant(db, data, op, p):
    if op == 'revoke_grant':
        gid = p['id']
        _check(type(gid) is int and 1 <= gid <= 2**53 - 1)
        _expect(data['grants'], 'id', gid, False, 128)
        db.execute('DELETE FROM ipam.access_grant WHERE id=%s', (gid,))
    else:
        group, vrf, code = p['group_id'], p['vrf'], p['department_code']
        _identifier(group)
        if group == ADMIN_GROUP:
            raise Problem(403, 'PROTECTED_GROUP')
        _check(_lookup(data['groups'], 'id', group) and vrf in data['vrfs'])
        _check(code is None or _lookup(data['departments'], 'code', code))
        _check(type(p['cidr']) is str and network(p['cidr']).subnet_of(IPv4Network(data['vrf_scopes'][vrf])))
        _list(p['actions'], len(DATA_ACTIONS))
        _check('read' in p['actions'] and set(p['actions']) <= DATA_ACTIONS)
        if len(data['grants']) >= 128:
            raise Problem(409, 'POLICY_LIMIT')
        result = db.execute('''INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                            VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id''',
                            (group, vrf, p['cidr'], code, sorted(p['actions']))).fetchone()
        if not result:
            raise Problem(409, 'ALREADY_EXISTS')
        gid, = result
    return 'grants', 'id', gid


def _register(db, data, payload):
    if payload['op'] == 'create_department':
        code, name = payload['code'], payload['name']
        _check(type(code) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,31}', code))
        _text(name, 60)
        _expect(data['departments'], 'code', code, True, 256)
        added = db.execute('''INSERT INTO ipam.department(code,name) VALUES (%s,%s)
                              ON CONFLICT DO NOTHING RETURNING code''', (code, name))
        if added.fetchone() is None:
            raise Problem(409, 'ALREADY_EXISTS')
        history = db.execute('''INSERT INTO ipam.department_history(code,name,valid_from)
                                VALUES (%s,%s,clock_timestamp()) RETURNING code,name''', (code, name))
        if history.fetchone() != (code, name):
            raise Problem(503, 'WRITE_FAILED')
        return code, {'code': code, 'name': name}

    vrf = payload['vrf']
    _identifier(vrf)
    _check(type(payload['scope']) is str)
    scope = network(payload['scope'])
    if len(data['vrfs']) >= 128:
        raise Problem(409, 'POLICY_LIMIT')
    saved = db.execute('''INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,%s)
                          ON CONFLICT DO NOTHING RETURNING vrf,management_cidr''', (vrf, scope)).fetchone()
    if not saved:
        raise Problem(409, 'ALREADY_EXISTS')
    if saved != (vrf, scope):
        raise Problem(503, 'WRITE_FAILED')
    history = db.execute('''INSERT INTO ipam.policy_history(vrf,version,valid_from)
                            VALUES (%s,1,clock_timestamp()) RETURNING version''', (vrf,)).fetchone()
    if history != (1,):
        raise Problem(503, 'WRITE_FAILED')
    return vrf, {'vrf': vrf, 'policy_version': 1, 'scope': str(scope)}


def update(db, actor, payload, request_id, *, setup=False):
    """Called after exclusive resolution. Any failed write, including audit, aborts the edit."""
    op = payload.get('op')
    if op in ('create_vrf', 'expand_vrf', 'create_pool') and not setup:
        raise Problem(403, 'FORBIDDEN')
    _check(type(op) is str and op in FIELDS and payload.keys() == FIELDS[op] | {'op', 'revision', 'reason'})
    _text(payload['reason'], 200)
    _check(type(payload['revision']) is int and 1 <= payload['revision'] <= 2**53 - 1)
    if payload['revision'] != actor.revision:
        raise Problem(409, 'POLICY_STALE')
    data = catalog(db, True)
    if op == 'create_pool':
        from workflow._apply import register_pool

        target = payload['vrf']
        _identifier(target)
        _check(target in data['vrfs'])
        before = None
        after = register_pool(db, actor, request_id, vrf=target, cidr=payload['cidr'], name=payload['name'],
                              ticket=payload['ticket'], reason=payload['reason'], version=payload['policy_version'])
    elif op == 'expand_vrf':
        from workflow._apply import expand_vrf

        target = payload['vrf']
        _identifier(target)
        _check(target in data['vrfs'] and type(payload['scope']) is str)
        before, after = expand_vrf(db, actor, request_id, payload, network(payload['scope']))
    elif op in ('create_vrf', 'create_department'):
        if not setup or 'manage_access' not in actor.actions:
            raise Problem(403, 'FORBIDDEN')
        before = None
        target, after = _register(db, data, payload)
    else:
        apply = {'group': _group, 'user': _user, 'grant': _grant}[op.split('_')[1]]
        table, key, target = apply(db, data, op, payload)
        before = _lookup(data[table], key, target)
        after = _lookup(catalog(db, True)[table], key, target)
        # User metadata and direct memberships are separate writes. Do not
        # acknowledge or audit a partially persisted change as successful.
        if table == 'users' and (after is None or after['name'] != payload['name']
                                 or after['enabled'] != payload['enabled']
                                 or set(after['groups']) != set(payload['groups'])):
            raise Problem(503, 'WRITE_FAILED')
    if before == after:
        raise Problem(409, 'NO_CHANGE')
    changed = db.execute('UPDATE ipam.access_state SET revision=revision+1 WHERE revision=%s RETURNING revision',
                         (actor.revision,)).fetchone()
    if not changed:
        raise Problem(409, 'POLICY_STALE')
    receipt = db.execute('''INSERT INTO ipam.access_audit
            (revision,request_id,actor,op,target,reason,before_data,after_data)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING revision''',
            (changed[0], request_id, actor.subject, op, str(target), payload['reason'],
             Jsonb(before) if before else None, Jsonb(after) if after else None)).fetchone()
    if receipt != changed:
        raise Problem(503, 'AUDIT_UNAVAILABLE')
    result = catalog(db, True)
    if op == 'create_pool':
        result['registered_pool'] = after
    elif op == 'expand_vrf' and (result['vrf_scopes'].get(target) != after['scope']
                                 or pool_versions(db, result).get(target) != after['policy_version']):
        raise Problem(503, 'WRITE_FAILED')
    return result
