"""Resolve a subject inside the resource owner's transaction, never from client scopes."""
import os
from ipaddress import IPv4Network

from . import Grant, Group, Principal, ancestors
from .defaults import GROUPS, USERS, grants


def seed_grants(db, vrfs):
    with db.cursor() as cur:
        cur.executemany('''INSERT INTO ipam.access_grant(group_id,vrf,cidr,department_code,actions)
                           VALUES (%s,%s,%s,%s,%s)''',
                        [(g.group_id, g.vrf, g.cidr, g.department_code, sorted(g.actions)) for g in grants(vrfs)])


def seed_access(db, *, vrfs=('core', 'lab')):
    with db.cursor() as cur:
        cur.executemany('INSERT INTO ipam.access_group VALUES (%s,%s,%s)',
                        [(g.id, g.name, g.parent_id) for g in GROUPS])
        cur.executemany('INSERT INTO ipam.access_user VALUES (%s,%s,true)',
                        [(subject, name) for subject, name, _ in USERS])
        cur.executemany('INSERT INTO ipam.access_member VALUES (%s,%s)',
                        [(subject, gid) for subject, _, gid in USERS])
    seed_grants(db, vrfs)


def resolve(db, subject, *, edit=False):
    # Lock the policy before any data or change-request locks. Concurrent readers
    # share it through response creation; edits acquire it exclusively from the start.
    if db.autocommit:
        raise RuntimeError('access policy requires a transaction')
    revision, = db.execute('SELECT revision FROM ipam.access_state FOR UPDATE' if edit else
                           'SELECT revision FROM ipam.access_state FOR SHARE').fetchone()
    row = db.execute('''SELECT name, ARRAY(SELECT group_id FROM ipam.access_member
                            WHERE subject=u.subject ORDER BY group_id)
                        FROM ipam.access_user u WHERE subject=%s AND enabled''', (subject,)).fetchone()
    if row is None:
        return None
    name, direct = row
    groups = {g.id: g for g in (Group(*r) for r in db.execute(
        'SELECT id, name, parent_id FROM ipam.access_group LIMIT 65'))}
    if len(groups) > 64 or len(direct) > 8:
        raise RuntimeError('invalid policy size')
    sources = ancestors(groups, direct)
    # Take the name from the joined VRF: a filtered row is not a legacy schema.
    rows = db.execute('''SELECT g.group_id, v.vrf, g.cidr, g.department_code, g.actions,
                                to_jsonb(v)->>'management_cidr'
                         FROM ipam.access_grant g LEFT JOIN ipam.vrf v USING(vrf)
                         WHERE g.group_id=ANY(%s) ORDER BY g.id LIMIT 129''', (sorted(sources),)).fetchall()
    if len(rows) > 128:
        raise RuntimeError('invalid grant count')
    if any(vrf is None for _, vrf, *_ in rows):
        raise RuntimeError('missing management scope')
    scopes = {}
    rights = []
    legacy = dense = False
    if os.getenv('IPAM_DISPOSABLE') == 'yes' and any(
            root is None or not net.subnet_of(IPv4Network(root)) for _, _, net, _, _, root in rows):
        # Only pre-026 upgrade probes and S4 load fixtures have data outside
        # the portal contract. Neither exception can be used by an account DB.
        legacy, dense = db.execute('''SELECT
            NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='ipam.vrf'::regclass
                        AND attname='management_cidr' AND NOT attisdropped),
            to_regclass('ipam_demo.capacity') IS NOT NULL
            WHERE to_regclass('ipam_demo.v2_marker') IS NOT NULL
              AND to_regclass('ipam.login_profile') IS NULL''').fetchone() or (False, False)
    for gid, vrf, net, department, actions, root in rows:
        if root is None and not legacy:
            raise RuntimeError('missing management scope')
        if root is not None:
            scope = IPv4Network(root)
            if scope.prefixlen != 16:
                raise RuntimeError('invalid management scope')
            if not net.subnet_of(scope) and not (dense and set(actions) <= {'read', 'history'}):
                raise RuntimeError('grant outside management scope')
            scopes[vrf] = root
        rights.append(Grant(gid, groups[gid].name, vrf, str(net), department, frozenset(actions)))
    return Principal(subject, name, tuple(groups[gid] for gid in direct), tuple(rights), revision,
                     tuple(sorted(scopes.items())))
