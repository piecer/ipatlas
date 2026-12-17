"""Acceptance drills for the isolated mixed profile, never for an external API."""
import argparse
import asyncio
import json
import os
import subprocess
import sys
from datetime import timedelta
from urllib.parse import urlsplit
from uuid import uuid4

import psycopg

from benchmark.read_load import phase
from ops.http_test import serve
from ops.mixed import coverage, replay
from ops.simulation import tick
from tests.test_live_read import Client


def _require_mixed():
    if not __debug__ or os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise RuntimeError('requires assertions and a fresh synthetic database')
    with psycopg.connect() as db:
        if db.execute('SELECT synthetic FROM ipam_demo.v2_marker CROSS JOIN ipam_demo.mixed').fetchall() != [(True,)]:
            raise RuntimeError('requires synthetic integrated profile')


def approval_journey(base):
    """Approval must stop during a real ingestion fault and resume only after replay."""
    _require_mixed()
    client = Client()
    client.url = base
    target = {'vrf': 'edge', 'ip': '10.10.11.8'}

    def point():
        return client.call('addresses', target)['items'][0]

    def count_dev():
        groups = client.call('rollups', {'vrf': 'edge', 'cidr': '10.10.11.0/24', 'group_by': 'using'})
        return sum(g['count'] for g in groups['groups'] if g['key'] == 'DEV')

    before = point()
    assert before['allocation'] == 'FREE' and before['activity'] == 'QUIET'
    previous = count_dev()
    data = {**target, 'action': 'ASSIGN', 'ticket': 'SYNTH-01', 'purpose': '통합 검증',
            'department_code': 'DEV', 'reason': '수집 복구 후 승인', 'policy_version': before['policy_version'],
            'address_version': before['address_version']}
    key = {'Idempotency-Key': str(uuid4())}
    preview = client.call('changes/preview', body=data)
    pending = client.call('changes', body=data, headers=key, status=202)
    assert pending['status'] == 'PENDING' and preview['diff_hash'] == pending['diff_hash']
    change_id = pending['change_id']

    def approve(status):
        return client.call(f'changes/{change_id}/approve', role='approver', route='changes/{id}/approve',
                           body={'diff_hash': pending['diff_hash']}, status=status)

    with psycopg.connect() as db:
        gap_end, = db.execute('SELECT clock_timestamp()').fetchone()
        gap_start = gap_end - timedelta(minutes=2)
        coverage(db, 'edge', gap_start, gap_end, quality='OUTAGE')
    tick()
    incident = point()
    assert (incident['activity'], incident['coverage_reason']) == ('UNKNOWN', 'OUTAGE')
    blocked = approve(409)
    assert blocked['code'] == 'COVERAGE_GAP' and point()['address_version'] == before['address_version']
    assert client.call('changes/' + change_id, role='approver', route='changes/{id}') == pending
    with psycopg.connect() as db:
        assert not db.execute("SELECT 1 FROM ipam.audit WHERE after_data->>'change_id'=%s", (change_id,)).fetchone()
        # A late observation elsewhere in the affected block is not a signal for .8.
        event = {'vrf': 'edge', 'ip': '10.10.11.1', 'source': 'SYNTH-FLOW', 'event_id': 'recovery:01',
                 'observed_at': (gap_end - timedelta(minutes=1)).isoformat()}
        outcome = replay(db, 'mixed:edge', 'events', [event, event])
        assert outcome == {'accepted': 1, 'duplicate': 1, 'quarantined': 0}
        recovered, = db.execute('SELECT clock_timestamp()').fetchone()
        coverage(db, 'edge', gap_start, recovered)
    assert point()['activity'] == 'QUIET'
    assert client.call('addresses', {'vrf': 'edge', 'ip': event['ip']})['items'][0]['activity'] == 'SEEN'
    applied = approve(200)
    assert applied['status'] == 'APPLIED' and applied == approve(200)
    assert client.call('changes', body=data, headers=key, status=202) == applied
    assert point()['using_department_code'] == 'DEV' and count_dev() == previous
    generation = tick()
    assert count_dev() == previous + 1
    with psycopg.connect() as db:
        audits, = db.execute("""SELECT count(*) FROM ipam.audit a JOIN ipam.outbox o ON o.audit_id=a.id
            WHERE a.after_data->>'change_id'=%s AND a.after_data->>'requester'='manager'
              AND a.actor='approver' AND o.published_at IS NOT NULL""", (change_id,)).fetchone()
        assert audits == 1
    return {'blocked': blocked['code'], 'audit_id': applied['audit_id'], 'audits': audits,
            'generation': generation, 'replay': outcome}


def _pulse():
    with psycopg.connect() as db:
        observed, = db.execute('SELECT clock_timestamp()').fetchone()
        event = {'source': 'SYNTH-FLOW', 'ip': '10.10.10.2', 'vrf': 'core', 'event_id': str(uuid4()),
                 'observed_at': observed.isoformat()}
        outcome = replay(db, 'mixed:core', 'events', [event])
        assert outcome['accepted'] == 1
    return observed


async def measure(port, users, *, updating):
    """Bounded smoke, not a 15-minute release gate. Fail on errors or a missing overlap."""
    args = argparse.Namespace(port=port, users=users, timeout=10, max_seconds=60)
    warm = await phase(args, 2)
    assert warm['complete'] and warm['errors'] == 0, warm
    readers = asyncio.create_task(phase(args, 10))
    if updating:
        await asyncio.sleep(0)  # enqueue the HTTP workers first
        observed = await asyncio.to_thread(_pulse)
        assert not readers.done(), 'the observation did not overlap the read phase'
    result = await readers
    assert result['complete'] and result['errors'] == 0, result
    if updating:
        with psycopg.connect() as db:
            assert db.execute("""SELECT last_seen FROM ipam.inventory_at('core','10.10.10.2/32',now())""").fetchone() == (observed,)
    return {'users': users, 'updates': int(updating), 'attempts': result['attempts'], 'errors': result['errors'],
            'rps': round(result['success_rps'], 2), 'warmup': warm['attempts'], 'endpoints': result['endpoints']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser', action='store_true')
    args = parser.parse_args()
    _require_mixed()
    from benchmark.reconcile import reconcile

    with serve(writes=True) as base:
        if args.browser:
            subprocess.run([sys.executable, 'tests/integrated_portal.py'], timeout=90, check=True)
            subprocess.run([sys.executable, 'tests/integrated_portal.py', '--base-url', base],
                           timeout=90, check=True)
            subprocess.run([sys.executable, 'tests/planning_browser.py', '--base-url', base],
                           timeout=90, check=True)
            from tests.dashboard_browser import exercise as dashboard
            from tests.followup_browser import exercise
            # ops.local integrate runs ScenarioTests on this same database first.
            dashboard(base, after_approval=True)
            exercise(base)
        for users in (1, 10, 50):
            for updating in (False, True):
                record = asyncio.run(measure(urlsplit(base).port, users, updating=updating))
                print(json.dumps({'load': record}, sort_keys=True), flush=True)
        generation = tick()
        result = reconcile(base)
        with psycopg.connect() as db:
            total, pending = db.execute('''SELECT count(*), count(*) FILTER (WHERE published_at IS NULL)
                                           FROM ipam.outbox''').fetchone()
            assert pending == 0
        print(json.dumps({'reconciled': result, 'generation': generation, 'outbox': total,
                          'pending': pending}, sort_keys=True))


if __name__ == '__main__':
    main()
