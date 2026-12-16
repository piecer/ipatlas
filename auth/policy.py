"""Resolve a demo subject inside the resource owner's transaction, never from client scopes."""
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
    rights = tuple(Grant(gid, groups[gid].name, vrf, str(net), department, frozenset(actions))
                   for gid, vrf, net, department, actions in db.execute('''
                       SELECT group_id, vrf, cidr::text, department_code, actions FROM ipam.access_grant
                       WHERE group_id=ANY(%s) ORDER BY id LIMIT 129''', (sorted(sources),)))
    if len(rights) > 128:
        raise RuntimeError('invalid grant count')
    return Principal(subject, name, tuple(groups[gid] for gid in direct), rights, revision)
