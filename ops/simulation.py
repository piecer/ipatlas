"""Advance only the isolated demo's synthetic feeds, then publish."""
import os
from uuid import uuid4

import psycopg

from ops.mixed import coverage, replay
from projections.worker import refresh


def tick():
    if os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise SystemExit('Not a disposable database')
    with psycopg.connect() as db:
        if db.execute('SELECT synthetic FROM ipam_demo.v2_marker').fetchall() != [(True,)]:
            raise SystemExit('Not a synthetic database')
        instant, = db.execute('SELECT now()').fetchone()
        integrated, = db.execute("SELECT to_regclass('ipam_demo.mixed') IS NOT NULL").fetchone()
        (site,), = db.execute("SELECT to_regclass('ipam_demo.small_site') IS NOT NULL").fetchall()
        scopes = ['coreIPFIX', 'coreARP', 'labIPFIX', 'labARP', 'mixed:core', 'mixed:lab', 'mixed:edge', 'mixed:dr']
        if site:
            from ops.small_demo import FEEDS

            scopes = list(FEEDS.values())
        if integrated:
            event = {'source': 'SYNTH-FLOW', 'ip': '10.10.14.1', 'vrf': 'core',
                     'event_id': 'pulse:' + uuid4().hex, 'observed_at': instant.isoformat()}
            if replay(db, 'mixed:core', 'events', [event])['accepted'] != 1:
                raise RuntimeError('synthetic pulse rejected')
        # Advancing a clock isn't a replay. Don't let an ordinary heartbeat
        # implicitly repair a newly reported outage since the previous tick.
        db.execute('LOCK TABLE ipam.coverage_interval IN SHARE ROW EXCLUSIVE MODE')
        for scope_id, last in db.execute("""WITH latest AS (
                SELECT scope_id, max(end_at) AS through FROM ipam.coverage_interval
                WHERE scope_id=ANY(%s)
                  AND quality='COMPLETE' GROUP BY scope_id)
            SELECT scope_id, through FROM latest l
            WHERE through >= now() - interval '300 seconds' AND through < now()
              AND NOT EXISTS (SELECT FROM ipam.coverage_interval bad
                  WHERE bad.scope_id=l.scope_id AND bad.quality <> 'COMPLETE'
                  AND bad.end_at >= l.through AND bad.start_at <= now())""", (scopes,)):
            if scope_id.startswith('mixed:'):
                if integrated:
                    coverage(db, scope_id.removeprefix('mixed:'), last, instant)
            else:
                db.execute("""INSERT INTO ipam.coverage_interval
                    (scope_id,start_at,end_at,completed_at,quality,reason)
                    VALUES (%s,%s,now(),now(),'COMPLETE','OK')""", (scope_id, last))
        return refresh(db, instant)


if __name__ == '__main__':
    print(f'synthetic generation={tick()}')
