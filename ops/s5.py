"""Rehearse one lab /28 handover and return on an isolated synthetic database."""
import argparse
import json
import os
import signal
from collections import Counter
from pathlib import Path
from uuid import uuid4

from ops import local, recovery


def _assign(host):
    return {'vrf': 'lab', 'ip': f'10.10.10.{host}', 'action': 'ASSIGN', 'address_version': 0,
            'policy_version': 1, 'ticket': f'S5-{host}', 'reason': '합성 전환 훈련',
            'department_code': 'DEV', 'purpose': 'S5 synthetic'}


def _submit(client, host):
    payload = _assign(host)
    headers = {'Idempotency-Key': str(uuid4())}
    preview = client.call('changes/preview', body=payload)
    pending = client.call('changes', body=payload, headers=headers, status=202)
    assert pending['status'] == 'PENDING' and preview['diff_hash'] == pending['diff_hash']
    assert pending == client.call('changes', body=payload, headers=headers, status=202)
    return pending


def _approve(client, pending, role='approver', status=200):
    return client.call('changes/' + pending['change_id'] + '/approve', route='changes/{id}/approve',
                       role=role, body={'diff_hash': pending['diff_hash']}, status=status)


def _closed(client):
    assert client.call('session')['write_enabled'] is False
    client.call('changes', body=_assign(137), headers={'Idempotency-Key': str(uuid4())}, status=403)


def _compare(client):
    import psycopg

    from ops import cutover

    data = client.call('addresses', {'vrf': cutover.VRF, 'cidr': str(cutover.NETWORK)})
    assert data['next_cursor'] is None and len(data['items']) == cutover.NETWORK.num_addresses
    rows = [(r['ip'], r['address_version'], r['allocation'], r['managing_department_code'],
             r['department_code'], r['purpose']) for r in data['items']]
    with psycopg.connect() as db:
        assert rows == [row[:6] for row in cutover._legacy(db)]
    return dict(Counter(r[2] for r in rows)), dict(Counter(r[4] or 'UNASSIGNED' for r in rows))


def _exercise(client, browser):
    import psycopg

    from ops import cutover
    from ops.simulation import tick

    _closed(client)
    departments = {}
    before, departments['before'] = _compare(client)
    cutover.legacy_assign('10.10.10.129')
    cutover.freeze()
    _closed(client)
    forwarded = cutover.activate()
    try:
        assert forwarded == 1 and client.call('session')['write_enabled'] is True
        activated, departments['activated'] = _compare(client)
        assert activated['ASSIGNED'] == before['ASSIGNED'] + 1
        try:
            cutover.legacy_assign('10.10.10.131')
        except RuntimeError as exc:
            if str(exc) != 'closed handover phase':
                raise
        else:
            raise RuntimeError('legacy write admitted during new ownership')
        for body, status in (({**_assign(131), 'vrf': 'core'}, 404), (_assign(144), 404),
                             ({**_assign(131), 'action': 'RESERVE', 'valid_to': '2099-01-01T00:00:00Z'}, 403)):
            client.call('changes', body=body, headers={'Idempotency-Key': str(uuid4())}, status=status)
        client.call('changes/preview', role='viewer', body=_assign(131), status=403)
        client.call('access', role='access', body={}, status=403)
        first = _submit(client, 131)
        _approve(client, first, role='manager', status=403)
        applied = _approve(client, first)
        assert applied['status'] == 'APPLIED' and applied == _approve(client, first)
        if browser:
            from tests.s5_browser import exercise
            second = exercise(client.url)
        else:
            second = _approve(client, _submit(client, 132))
        pending = _submit(client, 134)
    finally:
        # Commit the fence independently, before verifying any result or replaying.
        cutover.stop()
    receipts = [applied, second]
    _closed(client)
    _approve(client, pending, status=403)
    generation = tick()
    replayed = cutover.replay(receipts)
    duplicates = cutover.replay(receipts)
    final, departments['before_reopen'] = _compare(client)
    assert replayed == len(receipts) and duplicates == 0
    assert final['ASSIGNED'] == activated['ASSIGNED'] + replayed
    with psycopg.connect() as db:
        assert db.execute('SELECT count(*) FROM ipam.outbox WHERE published_at IS NULL').fetchone() == (0,)
        unapproved = db.execute('SELECT change_id::text FROM ipam.change_request WHERE audit_id IS NULL').fetchall()
        assert unapproved == [(pending['change_id'],)]
    cutover.reopen(receipts)
    _closed(client)
    _approve(client, pending, status=403)
    assert cutover.legacy_assign('10.10.10.137') == 2
    with psycopg.connect() as db:
        proof = db.execute("""SELECT l.allocation,s.allocation FROM ipam_demo.legacy l
                              JOIN ipam.current_address s ON s.ip=l.ip AND s.vrf='lab'
                              WHERE l.ip='10.10.10.137'""").fetchall()
        phases = [r[0] for r in db.execute('SELECT phase FROM ipam_demo.handover_log ORDER BY step')]
        (run, frozen, last), = db.execute('SELECT run_id,frozen_at,last_delta FROM ipam_demo.cutover').fetchall()
    assert proof == [('ASSIGNED', 'FREE')]
    assert phases == ['LEGACY', 'FROZEN', 'ATLAS', 'STOPPED', 'REPLAYED', 'RETURNED']
    return {'profile': 'synthetic-single-cluster', 'production_ready': False, 'run_id': str(run),
            'vrf': cutover.VRF, 'cidr': str(cutover.NETWORK), 'addresses': cutover.NETWORK.num_addresses,
            'backup': 'ipam_demo.backup', 'frozen_at': frozen.isoformat(), 'last_delta': last,
            'phases': phases, 'before': before, 'activated': activated, 'before_reopen': final,
            'departments': departments,
            'forwarded': forwarded, 'approved': len(receipts), 'replayed': replayed,
            'lost': len(receipts) - replayed, 'duplicate_replays': duplicates, 'pending_excluded': len(unapproved),
            'generation': generation, 'legacy_writable': True, 'browser': browser}


def drill(*, browser=False):
    if not __debug__ or os.getenv('PYTHONOPTIMIZE'):
        raise RuntimeError('requires Python assertions')
    import psycopg

    from ops import cutover
    from ops.http_test import serve
    from ops.seed import seed
    from tests.test_live_read import Client

    with local.private_engine():
        with local.private_postgres() as config:
            cid = recovery._private_container(config)
            local.install(config)
            os.environ.update(config)
            with psycopg.connect() as db:
                seed(db)
            cutover.install()
            with serve(writes=True) as base:
                client = Client()
                client.url = base
                report = _exercise(client, browser)
        assert not local.docker('ps', '-aq', '--no-trunc', '--filter', 'id=' + cid)
        assert not Path(config['PGHOST']).exists()
    return {**report, 'container_removed': True, 'verified': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--browser', action='store_true', help='Submit and approve the second assignment in Chromium')
    args = parser.parse_args()
    if not __debug__ or os.getenv('PYTHONOPTIMIZE'):
        parser.error('requires Python assertions')
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(drill(browser=args.browser), sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
