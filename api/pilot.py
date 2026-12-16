"""Read-only pilot views and local synthetic SSO protocol, not an external identity service."""
import re

from importers.compare import NETWORK, compare, legacy_snapshot
from . import inventory
from .inputs import Problem

PREFIX = '/api/v2/pilot/'
PUBLIC = (PREFIX + 'ticket', PREFIX + 'exchange')
READS = frozenset('/api/v2/' + name for name in ('session', 'addresses', 'rollups', 'history', 'pilot/status'))


def identify(request, broker):
    path = request.url.path
    credentials = request.headers.getlist('authorization')
    if request.method == 'POST' and path.startswith(PREFIX):
        if request.headers.getlist('origin') != ['http://' + request.headers['host']]:
            raise Problem(403, 'FORBIDDEN')
        if request.state.params:
            raise Problem()
        if path in PUBLIC:
            if credentials:
                raise Problem(401, 'UNAUTHENTICATED')
            return None
    subject = broker.subject(credentials[0]) if len(credentials) == 1 else None
    if not subject:
        raise Problem(401, 'UNAUTHENTICATED')
    if not ((request.method == 'GET' and path in READS) or
            (request.method == 'POST' and path == PREFIX + 'logout')):
        raise Problem(403, 'FORBIDDEN')
    return subject


def exchange(broker, payload, *, issue):
    expected = {'nonce'} if issue else {'nonce', 'ticket'}
    if payload.keys() != expected or not all(isinstance(v, str) for v in payload.values()):
        raise Problem()
    nonce = payload['nonce']
    if not re.fullmatch('[0-9a-f]{64}', nonce):
        raise Problem()
    try:
        if issue:
            return {'ticket': broker.issue(nonce)}
        if not 32 <= len(payload['ticket']) <= 2048:
            raise Problem()
        session = broker.exchange(payload['ticket'], nonce)
    except RuntimeError as exc:
        raise Problem(429, 'BUSY') from exc
    if not session:
        raise Problem(401, 'UNAUTHENTICATED')
    return {'session': session, 'expires_in': 900}


def status(db, actor, params, cursors):
    if params:
        raise Problem()
    query = {'vrf': 'core', 'cidr': str(NETWORK)}
    page = inventory.addresses(db, actor, query, cursors)
    rows = page['items']
    if page['next_cursor'] is not None or len(rows) > NETWORK.num_addresses:
        raise Problem(503, 'INCOMPLETE_PILOT')
    full = inventory.scope(actor, 'core', NETWORK) == ((NETWORK, None),)
    departments = {}
    for code, name, parent in db.execute('''SELECT code,name,parent_code FROM ipam.department_history
            WHERE tstzrange(valid_from,valid_to,'[)') @> transaction_timestamp() ORDER BY code LIMIT 257'''):
        departments[code] = (name, parent)
    if len(departments) > 256:
        raise Problem(503, 'DIRECTORY_LIMIT')
    visible = {r['department_code'] for r in rows if r['department_code'] is not None}
    # A full block allows its organizational paths, not the rest of the directory.
    if full:
        for code in tuple(visible):
            while code in departments:
                parent = departments[code][1]
                if parent is None or parent in visible:
                    break
                visible.add(parent)
                code = parent
    directory = [dict(code=code, name=name, parent_code=parent if parent in visible else None)
                 for code, (name, parent) in departments.items() if code in visible]
    comparison = compare(legacy_snapshot(), rows, departments) if full else None
    return dict(**query, as_of=page['as_of'], visible=len(rows), uncovered=sum(not r['covered'] for r in rows),
                departments=directory, comparison=comparison)
