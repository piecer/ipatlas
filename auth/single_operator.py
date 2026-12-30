"""Per-server, temporary ledger scope for the authenticated directory owner."""
from ipaddress import IPv4Network

from . import ADMIN_GROUP, Grant, Principal

# Neither a directory group nor an approver. ':' is outside the group ID grammar.
SOURCE = 'single:operator'
ACTIONS = frozenset(('read', 'history', 'request', 'audit', 'export'))


def fresh_login(db, session, started):
    # Never promote a pre-existing browser session on a server mode change.
    return db.execute('''SELECT 1 FROM ipam.login_session
                         WHERE id=%s AND subject='access' AND issued_at>=%s''',
                      (session.id, started)).fetchone() is not None


def inventory_actor(db, admin, *, local):
    """The caller holds the policy lock and has already resolved the real owner."""
    if (admin is None or admin.subject != 'access' or admin.actions != {'manage_access'} or admin.grants
            or len(admin.groups) != 1 or admin.groups[0].id != ADMIN_GROUP or admin.groups[0].parent_id is not None):
        raise RuntimeError('missing single operator')
    # Check the connection performing this read/write or background export, not
    # just the one used at startup. A filtered inventory is not a whole ledger.
    db.execute('SET LOCAL row_security = off')
    # Installation metadata is read-only for the web role; a row lock would
    # require UPDATE on it. Profile changes are offline maintenance only.
    profile = db.execute('''SELECT version,local_only FROM ipam.login_profile
        WHERE to_regclass('ipam_demo.read_pilot') IS NULL AND to_regclass('ipam_demo.cutover') IS NULL
          AND (to_regclass('ipam_demo.v2_marker') IS NOT NULL)=local_only''').fetchall()
    if profile != [(1, local)]:
        raise RuntimeError('unexpected account profile')
    rows = db.execute('''SELECT vrf,management_cidr FROM ipam.vrf
                         WHERE deleted_at IS NULL LIMIT 129''').fetchall()
    if len(rows) > 128 or any(not isinstance(net, IPv4Network) for _, net in rows):
        raise RuntimeError('invalid operator scope')
    # Match Principal.vrfs even when the database sorts punctuation differently.
    scopes = tuple(sorted((vrf, str(net)) for vrf, net in rows))
    grants = tuple(Grant(SOURCE, '1인 운영', vrf, net, None, ACTIONS) for vrf, net in scopes)
    # Keep the directory administrator and data-plane permissions separate.
    # No persistent group, access rule or human approval right is created.
    return Principal(admin.subject, admin.name, (), grants, admin.revision, scopes)
