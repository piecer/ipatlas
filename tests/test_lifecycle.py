"""S3: actual approval transactions with a private VRF and rollback per test."""
import os
import unittest
from datetime import datetime, timedelta
from dataclasses import replace
from uuid import uuid4

from tests import test_workflow


@unittest.skipUnless(os.getenv('IPAM_DISPOSABLE') == 'yes', 'requires disposable PG')
class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.case = c = test_workflow.WorkflowTests()
        self.addCleanup(c.doCleanups)
        c.setUp()
        c.quiet()
        self.db = c.db
        self.w = c.w
        self.ip = c.assign['ip']
        self.aid, = self.db.execute('SELECT id FROM ipam.address WHERE vrf=%s AND ip=%s',
                                    (c.vrf, self.ip)).fetchall()[0]

    def apply(self, body):
        return self.case.approve(self.case.submit(body, str(uuid4())))

    def hold(self, **options):
        c = self.case
        self.apply(dict(c.assign, **options))
        result = self.apply(c.release(self.ip, 1))
        self.assertEqual((2, 'BLOCKED', c.target), c.address())
        self.finish = dict(c.release(self.ip, 2), action='FINALIZE', release_id=result['change_id'])
        self.undo = dict(self.finish, action='COMPENSATE')
        del self.undo['checks']
        return result

    def reject(self, code, payload, status=409):
        self.case.denied(status, code, self.w.preview, self.case.requester, payload)

    def yesterday(self):
        # Backdate the entire approval transaction, not individual ledger or
        # audit records. This private schema and fixture exist only until rollback.
        run = self.db.execute
        run('''CREATE SCHEMA test_s3_clock;
               CREATE FUNCTION test_s3_clock.clock_timestamp() RETURNS timestamptz
                 LANGUAGE sql AS $$ SELECT pg_catalog.clock_timestamp() - interval '25 hours' $$;
               SET LOCAL search_path=test_s3_clock,pg_catalog,public''')
        run('''INSERT INTO ipam.coverage_interval
               (scope_id,start_at,end_at,completed_at,quality,reason)
               VALUES (%s,clock_timestamp()-interval '31 days',clock_timestamp(),clock_timestamp(),'COMPLETE','OK')''',
            (self.case.vrf,))

    def mature(self, **options):
        self.yesterday()
        self.hold(**options)
        self.db.execute('RESET search_path')

    def test_compensation_cannot_outlive_original_term_even_during_final_write(self):
        from unittest.mock import patch
        c = self.case
        end, = self.db.execute("SELECT now() + interval '5 minutes'").fetchone()
        stamp = end.isoformat().replace('+00:00', 'Z')
        self.hold(valid_to=stamp)
        change = c.submit(self.undo)
        with self.subTest('receipt'):
            self.assertEqual(stamp, change['expires_at'])
        # A pending request from an earlier server may have a longer deadline.
        self.db.execute("UPDATE ipam.change_request SET expires_at=requested_at+interval '15 minutes' WHERE change_id=%s",
                        (change['change_id'],))
        apply = self.w.apply

        def cross_boundary(db, *args):
            audit_id = apply(db, *args)
            db.execute('''CREATE SCHEMA test_s3_after;
                CREATE FUNCTION test_s3_after.clock_timestamp() RETURNS timestamptz
                  LANGUAGE sql AS $$ SELECT pg_catalog.clock_timestamp() + interval '6 minutes' $$;
                SET LOCAL search_path=test_s3_after,pg_catalog,public''')
            return audit_id

        with patch.object(self.w, 'apply', cross_boundary):
            c.denied(409, 'APPROVAL_EXPIRED', self.w.approve, c.approver, change['change_id'], change['diff_hash'])
        self.assertEqual((2, 'BLOCKED', c.target), c.address())
        self.assertIsNone(self.w.get_change(self.db, c.requester, change['change_id'])['audit_id'])

    def test_inherited_compensation_rejects_scheduled_manager_change_without_version_bump(self):
        c = self.case
        self.db.execute('''INSERT INTO ipam.allocation(address_id,state,valid_from)
                           VALUES (%s,'ASSIGNED',now()-interval '3 days')''', (self.aid,))
        self.db.execute('''INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
                           VALUES (%s,'192.0.2.0/25',%s,now()-interval '1 hour')''', (c.vrf, c.target))
        self.yesterday()
        released = self.apply(c.release(self.ip, 0))
        self.db.execute('RESET search_path')
        self.assertEqual((1, 'BLOCKED', c.source), c.address())
        undo = dict(c.release(self.ip, 1), action='COMPENSATE', release_id=released['change_id'])
        del undo['checks']
        self.reject('HOLD_MISMATCH', undo)

    def test_mature_release_requires_a_second_approval_and_disallows_late_compensation(self):
        self.mature()
        c = self.case
        pending = c.submit(self.finish, str(uuid4()))
        other = c.submit(self.undo, str(uuid4()))
        self.assertEqual('BLOCKED', c.address()[1])
        approved = c.approve(pending)
        self.assertEqual(approved, c.approve(pending))
        self.assertEqual((3, 'FREE', c.source), c.address())
        self.assertEqual('FREE', c.audit(approved)[1]['allocation'])
        c.denied(409, 'VERSION_CONFLICT', self.w.approve, c.approver, other['change_id'], other['diff_hash'])

    def test_mature_release_revalidates_observation_and_previous_term(self):
        end, = self.db.execute("SELECT now() - interval '1 hour'").fetchone()
        self.mature(valid_to=end.isoformat().replace('+00:00', 'Z'))
        self.reject('ORIGINAL_EXPIRED', self.undo)
        c = self.case
        pending = c.submit(self.finish, str(uuid4()))
        c.seen()
        c.denied(409, 'RECENT_EVIDENCE', self.w.approve, c.approver, pending['change_id'], pending['diff_hash'])
        self.assertEqual((2, 'BLOCKED', c.target), c.address())

    def test_protection_also_blocks_new_assignments_and_reservations(self):
        c = self.case
        self.db.execute("INSERT INTO ipam.release_blocker VALUES (%s,'VIP')", (self.aid,))
        self.reject('DEPENDENCY_BLOCKED', c.assign)
        end, = self.db.execute("SELECT now() + interval '1 hour'").fetchone()
        self.reject('DEPENDENCY_BLOCKED', dict(c.assign, action='RESERVE', valid_to=end.isoformat().replace('+00:00', 'Z')))

    def test_attestation_and_dependency_recheck(self):
        c = self.case
        self.apply(c.assign)
        release = c.release(self.ip, 1)
        self.reject('INVALID_INPUT', dict(release, checks='NO'), 422)
        self.reject('INVALID_INPUT', {k: v for k, v in release.items() if k != 'checks'}, 422)
        change = c.submit(release, str(uuid4()))
        self.db.execute("INSERT INTO ipam.release_blocker VALUES (%s, 'DNS')", (self.aid,))
        c.denied(409, 'DEPENDENCY_BLOCKED', self.w.approve, c.approver, change['change_id'], change['diff_hash'])
        self.assertEqual(c.address(), (1, 'ASSIGNED', c.target))
        self.assertFalse(self.db.execute('SELECT FROM ipam.release_hold WHERE address_id=%s', (self.aid,)).fetchall())

    def test_release_then_compensation_appends_history_and_cannot_undo_again(self):
        c = self.case
        result = self.hold()
        self.reject('RELEASE_GRACE', self.finish)
        self.reject('NOT_FREE', dict(c.assign, address_version=2))
        self.reject('HOLD_MISMATCH', dict(self.undo, release_id=str(uuid4())))
        self.reject('INVALID_INPUT', dict(self.undo, release_id='no'), 422)
        self.reject('INVALID_INPUT', dict(self.undo, purpose='substitution'), 422)
        key = str(uuid4())
        pending = c.submit(self.undo, key)
        other = c.submit(self.undo, str(uuid4()))
        applied = c.approve(pending)
        self.assertEqual(applied, c.approve(pending))
        self.assertEqual(applied, c.submit(self.undo, key))
        self.assertEqual((3, 'ASSIGNED', c.target), c.address())
        c.denied(409, 'VERSION_CONFLICT', self.w.approve, c.approver, other['change_id'], other['diff_hash'])
        self.reject('HOLD_MISMATCH', dict(self.undo, address_version=3))
        expected = [datetime.fromisoformat(x['as_of']) for x in (result, applied)]
        intervals = self.db.execute('''SELECT state,purpose,valid_from,valid_to FROM ipam.allocation
                                      WHERE address_id=%s ORDER BY valid_from''', (self.aid,)).fetchall()
        self.assertEqual(['ASSIGNED', 'BLOCKED', 'ASSIGNED'], [row[0] for row in intervals])
        self.assertEqual(expected, [row[3] for row in intervals[:-1]])
        self.assertEqual(expected, [row[2] for row in intervals[1:]])
        self.assertEqual(c.assign['purpose'], intervals[-1][1])
        self.assertEqual(result['change_id'], c.audit(applied)[1]['release_id'])
        self.assertEqual((3,), self.db.execute('''SELECT count(*) FROM ipam.outbox o JOIN ipam.audit a ON a.id=o.audit_id
                                                   WHERE a.address_id=%s''', (self.aid,)).fetchone())

    def test_compensation_may_not_overwrite_a_later_delegation_or_expose_original_owner(self):
        c = self.case
        self.hold()
        limited = replace(c.requester, codes=frozenset({c.source}))
        c.denied(404, 'NOT_FOUND', self.w.preview, limited, self.undo)
        self.apply(c.delegate)
        self.reject('VERSION_CONFLICT', self.undo)
        self.reject('HOLD_MISMATCH', dict(self.undo, policy_version=2))
        self.assertEqual((2, 'BLOCKED', c.target), c.address())

    def test_future_reservation_and_effective_outbox(self):
        c = self.case
        now, = self.db.execute('SELECT clock_timestamp()').fetchall()[0]
        start = now + timedelta(hours=1)
        end = start + timedelta(hours=2)

        def stamp(x):
            return x.isoformat().replace('+00:00', 'Z')

        body = dict(c.assign, action='RESERVE', valid_from=stamp(start), valid_to=stamp(end))
        self.reject('INVALID_INPUT', dict(body, valid_from=stamp(end)), 422)
        self.reject('INVALID_INPUT', dict(body, valid_from=stamp(now)), 422)
        self.reject('INVALID_INPUT', dict(body, action='ASSIGN'), 422)
        result = self.apply(body)
        self.assertEqual(stamp(start), c.audit(result)[2]['effective_at'])
        self.assertEqual((1, 'FREE', c.source), c.address())
        self.reject('NOT_FREE', dict(c.assign, address_version=1))
        for t, state, planned in [(now, 'FREE', True), (start, 'RESERVED', False), (end, 'FREE', False)]:
            self.assertEqual((state, planned), self.db.execute('''SELECT allocation, future_reserved
                FROM ipam.inventory_at(%s, '192.0.2.5/32', %s)''', (c.vrf, t)).fetchone())

    def test_follow_up_must_cover_the_previous_managing_department(self):
        c = self.case
        self.hold()
        self.apply(c.delegate)
        limited = replace(c.requester, codes=frozenset({c.target}))
        # Even though the target now owns both the hold and the prefix, the original
        # management department must still be authorized on this release.
        c.denied(404, 'NOT_FOUND', self.w.preview, limited, dict(self.finish, policy_version=2))

    def test_audit_failure_cannot_close_an_existing_hold(self):
        c = self.case
        self.hold()
        pending = c.submit(self.undo, str(uuid4()))
        self.db.execute('''CREATE FUNCTION pg_temp.deny_audit() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
            CREATE TRIGGER deny_audit BEFORE INSERT ON ipam.audit FOR EACH ROW EXECUTE FUNCTION pg_temp.deny_audit()''')
        c.denied(503, 'WRITE_FAILED', self.w.approve, c.approver, pending['change_id'], pending['diff_hash'])
        self.assertEqual((2, 'BLOCKED', c.target), c.address())
        self.assertIsNone(self.w.get_change(self.db, c.requester, pending['change_id'])['audit_id'])
        self.db.execute('DROP TRIGGER deny_audit ON ipam.audit')
        self.assertEqual('APPLIED', c.approve(pending)['status'])

    def test_future_start_caps_approval_deadline(self):
        c = self.case
        start, = self.db.execute("SELECT clock_timestamp() + interval '4 min'").fetchall()[0]
        end = start + timedelta(hours=1)
        body = dict(c.assign, action='RESERVE', valid_from=start.isoformat().replace('+00:00', 'Z'),
                    valid_to=end.isoformat().replace('+00:00', 'Z'))
        self.assertEqual(body['valid_from'], c.submit(body)['expires_at'])
