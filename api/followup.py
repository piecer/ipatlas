"""Read-only, fixed-range checkpoints for the synthetic post-handover review."""
from datetime import timedelta
from ipaddress import IPv4Network

from .inputs import Problem
from .inventory import utc

VRF = 'lab'
NETWORK = IPv4Network('10.10.10.128/28')
BLOCK = NETWORK.supernet(new_prefix=24)
OFFSETS = (('baseline', 0), ('day', 24), ('week', 168))


def eligible(actor):
    # The report includes range-wide feedback. No partial, masked, or cross-VRF totals.
    grants = [IPv4Network(g.cidr) for g in actor.matching(VRF, 'history')
              if 'read' in g.actions and g.department_code is None]
    return all(any(ip in net for net in grants) for ip in NETWORK)


def _origin(db, profile):
    if profile == 'rehearsal':
        rows = db.execute('''SELECT c.phase, l.recorded_at, transaction_timestamp()
                             FROM ipam_demo.cutover c CROSS JOIN ipam_demo.handover_log l
                             WHERE l.phase='ATLAS' AND c.phase IN ('ATLAS','STOPPED','REPLAYED','RETURNED')''').fetchall()
    else:
        rows = db.execute("""SELECT 'SIMULATED', seeded_at - interval '168 hours', transaction_timestamp()
                             FROM ipam_demo.mixed LIMIT 2""").fetchall()
    if len(rows) != 1 or rows[0][1] > rows[0][2]:
        raise Problem(409, 'FOLLOWUP_NOT_READY')
    return rows[0]


def _feedback(db, start, at):
    row = db.execute('''SELECT count(c.id) FILTER (WHERE kind='INQUIRY'),
                               count(c.id) FILTER (WHERE kind='MISJUDGMENT'),
                               count(c.id) FILTER (WHERE c.closed_at IS NULL OR c.closed_at > %(at)s)
                        FROM ipam_demo.followup_feed f LEFT JOIN ipam_demo.followup_case c
                          ON c.opened_at BETWEEN %(start)s AND %(at)s
                        WHERE f.through_at >= %(at)s GROUP BY f.singleton''', {'start': start, 'at': at}).fetchone()
    if row is None:
        return None
    return {'inquiries': row[0], 'misjudgments': row[1], 'open': row[2]}


def _snapshot(db, at):
    rows = db.execute('''SELECT ip,department_code,department,managing_department_code,using_department_code,
                                allocation,activity,covered
                         FROM ipam.inventory_at(%s,%s,%s) WHERE history_complete ORDER BY ip LIMIT 17''',
                      (VRF, NETWORK, at)).fetchall()
    if [r[0] for r in rows] != list(NETWORK):
        raise Problem(409, 'HISTORY_INCOMPLETE')
    groups, current = {}, []
    for ip, code, name, managing, using, allocation, activity, covered in rows:
        if any(v is not None and (not 1 <= len(v) <= limit or not v.isprintable() or v != v.strip())
               for v, limit in ((code, 64), (name, 256))):
            raise Problem(409, 'HISTORY_INCOMPLETE')
        group = groups.setdefault(code, {
            'code': code, 'name': name, 'total': 0, 'assigned': 0, 'reserved': 0, 'blocked': 0, 'free': 0,
            'assigned_seen': 0, 'assigned_quiet': 0, 'assigned_unknown': 0, 'free_seen': 0, 'uncovered': 0,
        })
        group['total'] += 1
        group[allocation.lower()] += 1
        if allocation == 'ASSIGNED':
            group['assigned_' + activity.lower()] += 1
        if allocation == 'FREE' and activity == 'SEEN':
            group['free_seen'] += 1
        if not covered:
            group['uncovered'] += 1
        current.append((ip, code, managing, using, allocation, activity))
    return list(groups.values()), current


def _publication(db, now, current):
    head = db.execute('SELECT generation,as_of FROM ipam.rollup_head').fetchone()
    if not head or not 1 <= head[0] <= 9007199254740991 or head[1] > now:
        raise Problem(503, 'ROLLUP_NOT_READY')
    generation, at = head
    # Compare host membership, not just sums. Use only the sixteen bits inside this /28.
    published = db.execute('''SELECT %s::inet+i,department_code,managing_department_code,using_department_code,
                                     allocation,activity
                              FROM ipam.rollup CROSS JOIN generate_series(0,15) i
                              WHERE generation=%s AND vrf=%s AND block=%s
                                AND get_bit(members, %s+i)=1 ORDER BY i LIMIT 17''',
                           (NETWORK.network_address, generation, VRF, BLOCK,
                            int(NETWORK.network_address) - int(BLOCK.network_address))).fetchall()
    return {'generation': generation, 'as_of': utc(at), 'lag_seconds': (now - at).total_seconds(),
            'matches': published == current}


def report(db, actor, params, profile):
    if params:
        raise Problem()
    if not profile or not eligible(actor):
        raise Problem(404, 'NOT_FOUND')
    phase, start, now = _origin(db, profile)
    checkpoints = []
    times = [(key, start + timedelta(hours=hours)) for key, hours in OFFSETS]
    for key, at in [*times, ('current', now)]:
        snapshot = None
        if at <= now:
            departments, current = _snapshot(db, at)
            feedback = _feedback(db, start, at) if profile == 'synthetic-history' else None
            snapshot = {'departments': departments, 'feedback': feedback}
        checkpoints.append({'key': key, 'at': utc(at), 'snapshot': snapshot})
    return {'as_of': utc(now), 'profile': profile, 'vrf': VRF, 'cidr': str(NETWORK), 'phase': phase,
            'started_at': utc(start), 'decision': 'HOLD', 'production_ready': False,
            'publication': _publication(db, now, current), 'checkpoints': checkpoints}
