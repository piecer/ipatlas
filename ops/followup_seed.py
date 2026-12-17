"""Synthetic post-cutover history, installed only inside mixed.populate's transaction."""
import os
from datetime import UTC, timedelta


def install(db, seeded_at):
    if (os.getenv('IPAM_DISPOSABLE') != 'yes' or db.execute('''
            SELECT synthetic, seeded_at FROM ipam_demo.v2_marker CROSS JOIN ipam_demo.mixed
            ''').fetchall() != [(True, seeded_at)]):
        raise RuntimeError('synthetic mixed DB required')

    cutover = seeded_at.astimezone(UTC) - timedelta(hours=168)

    def at(hour):
        return cutover + timedelta(hours=hour)

    # Only UTC instants representable by datetime, not PostgreSQL infinities.
    db.execute('''CREATE TABLE ipam_demo.followup_case (
        id smallint PRIMARY KEY CHECK (id BETWEEN 1 AND 64),
        kind text NOT NULL CHECK (kind IN ('INQUIRY', 'MISJUDGMENT')),
        opened_at timestamptz NOT NULL CHECK (opened_at >= '0001-01-01Z' AND opened_at < '10000-01-01Z'),
        closed_at timestamptz CHECK (closed_at >= opened_at AND closed_at < '10000-01-01Z')
    )''')
    db.execute('''CREATE TABLE ipam_demo.followup_feed (
        singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
        through_at timestamptz NOT NULL CHECK (through_at >= '0001-01-01Z' AND through_at < '10000-01-01Z')
    )''')
    db.execute('INSERT INTO ipam_demo.followup_feed (through_at) VALUES (%s)', (seeded_at,))
    db.execute('''INSERT INTO ipam_demo.followup_case (id, kind, opened_at, closed_at) VALUES
                  (1, 'INQUIRY', %s, %s), (2, 'MISJUDGMENT', %s, NULL), (3, 'INQUIRY', %s, %s)''',
               (at(1), at(24), at(24), at(48), at(72)))
    inserted = db.execute("""
        INSERT INTO ipam.allocation (address_id, state, department_code, purpose, valid_from, valid_to)
        SELECT id, 'ASSIGNED', 'DEV', '전환 후 모의 배정', %s, %s FROM ipam.address
        WHERE vrf = 'lab' AND ip = '10.10.10.131'
    """, (at(12), at(96)))
    if inserted.rowcount != 1:
        raise RuntimeError('expected one synthetic lab address')
