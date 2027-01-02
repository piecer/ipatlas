import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Network
from threading import Barrier
from time import monotonic, sleep
from uuid import UUID, uuid4

from tests.vrf_fixture import insert_vrf


@dataclass(frozen=True)
class Actor:
    subject: str
    vrf: str
    actions: frozenset = frozenset({"request", "approve"})
    network: str = "192.0.2.0/24"
    codes: frozenset | None = None

    def lookup(self, db, subject):
        return Actor(subject, self.vrf)

    def networks(self, vrf, action):
        return [IPv4Network(self.network)] if vrf == self.vrf else []

    def departments(self, vrf):
        return self.codes if vrf == self.vrf else frozenset()

    def allows(self, action, vrf, ip, department_code):
        return (action in self.actions and vrf == self.vrf
                and IPv4Address(ip) in IPv4Network(self.network)
                and (self.codes is None or department_code in self.codes))


@unittest.skipUnless(os.getenv("IPAM_DISPOSABLE") == "yes", "requires migrated disposable PG")
class WorkflowTests(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.db = psycopg.connect("")
        self.addCleanup(self.db.close)
        self.addCleanup(self.db.rollback)
        tag = uuid4().hex[:12]
        self.vrf = "wf" + tag
        self.source, self.target, self.child = (letter + tag for letter in "ABC")
        self.requester = Actor("requester", self.vrf)
        self.approver = Actor("reviewer", self.vrf, frozenset({"approve"}))
        self.key = str(uuid4())
        self.delegate = {
            "action": "DELEGATE",
            "vrf": self.vrf,
            "cidr": "192.0.2.0/24",
            "department_code": self.target,
            "policy_version": 1,
            "reason": "reorganization",
            "ticket": "CHG-1",
        }
        self.assign = {
            "action": "ASSIGN",
            "vrf": self.vrf,
            "ip": "192.0.2.5",
            "address_version": 0,
            "policy_version": 1,
            "department_code": self.target,
            "purpose": "web server",
            "reason": "scheduled deployment",
            "ticket": "CHG-2",
        }
        run = self.db.execute
        insert_vrf(self.db, self.vrf, '192.0.0.0/16')
        for code in (self.source, self.target, self.child):
            run("INSERT INTO ipam.department(code, name) VALUES (%s, %s)", (code, code))
            run("""INSERT INTO ipam.department_history(code, name, valid_from)
                   VALUES (%s, %s, now() - interval '1 year')""", (code, code))
        run("""INSERT INTO ipam.policy_history(vrf, version, valid_from)
               VALUES (%s, 1, now() - interval '1 year')""", (self.vrf,))
        run("""WITH added AS (
                   INSERT INTO ipam.address(vrf, ip)
                   SELECT %s, '192.0.2.0'::inet + i FROM generate_series(0, 255) AS i
                   RETURNING id)
               INSERT INTO ipam.address_lifecycle(address_id, valid_from)
               SELECT id, now() - interval '1 year' FROM added""", (self.vrf,))
        run("""INSERT INTO ipam.prefix(vrf, network, department_code, valid_from)
               VALUES (%s, '192.0.2.0/24', %s, now() - interval '1 year'),
                      (%s, '192.0.2.128/25', %s, now() - interval '1 year')""",
            (self.vrf, self.source, self.vrf, self.child))
        run("""INSERT INTO ipam.allocation(address_id, state, department_code, valid_from)
               SELECT id, CASE WHEN ip = '192.0.2.0' THEN 'BLOCKED' ELSE 'ASSIGNED' END,
                      CASE WHEN ip <> '192.0.2.0' THEN %s END, now() - interval '1 day'
               FROM ipam.address WHERE vrf = %s AND ip IN ('192.0.2.0','192.0.2.2','192.0.2.3')""",
            (self.child, self.vrf))
        import workflow
        self.w = workflow

    def denied(self, status, code, fn, *args):
        with self.assertRaises(self.w.ChangeError) as caught:
            fn(self.db, *args)
        self.assertEqual((caught.exception.status, caught.exception.code), (status, code))

    def test_validation(self):
        for bad in (None, [], {}, {"reason": " "}, {"action": []}, {"ticket": None},
                    {"department_code": ""}, {"ticket": "\x00"}, {"actor": "admin"},
                    {"ip": "192.0.2.1"}, {"cidr": "192.0.2.0"}, {"cidr": "192.0.2.4/24"},
                    {"cidr": "192.0.2.0/23"}, {"cidr": "::/24"}, {"policy_version": True},
                    {"policy_version": 2**63}, {"policy_version": -1}, {"action": "OTHER"}):
            body = {**self.delegate, **bad} if bad else bad
            with self.subTest(bad=bad):
                self.denied(422, "INVALID_INPUT", self.w.preview, self.requester, body)

    def test_scope(self):
        no_action = replace(self.requester, actions=frozenset({"read"}))
        self.denied(403, "FORBIDDEN", self.w.preview, no_action, self.delegate)
        for limited in (replace(self.requester, vrf="other"),
                        replace(self.requester, network="192.0.2.0/25"),
                        replace(self.requester, codes=frozenset({self.source, self.child})),
                        replace(self.requester, codes=frozenset({self.target, self.child})),
                        replace(self.requester, codes=frozenset({self.source, self.target}))):
            with self.subTest(limited=limited):
                self.denied(404, "NOT_FOUND", self.w.preview, limited, self.delegate)
        self.denied(404, "NOT_FOUND", self.w.preview, self.requester,
                    dict(self.delegate, department_code="absent"))
        self.denied(409, "VERSION_CONFLICT", self.w.preview, self.requester,
                    dict(self.delegate, policy_version=2))
        self.db.execute("""DELETE FROM ipam.address_lifecycle WHERE address_id =
                          (SELECT id FROM ipam.address WHERE vrf = %s AND ip = '192.0.2.0')""",
                        (self.vrf,))
        self.denied(409, "HISTORY_INCOMPLETE", self.w.preview, self.requester, self.delegate)

    def submit(self, body=None, key=None):
        return self.w.submit(self.db, self.requester, body or self.delegate, key or self.key)

    def test_pending(self):
        preview = self.w.preview(self.db, self.requester, self.delegate)
        pending = self.submit()
        ident = pending["change_id"]
        self.assertEqual(str(UUID(ident)), ident)
        self.assertGreater(datetime.fromisoformat(pending["expires_at"]),
                           datetime.fromisoformat(pending["as_of"]))
        self.assertEqual(pending, dict(preview, as_of=pending["as_of"], status="PENDING",
                                       expires_at=pending["expires_at"], change_id=ident))
        for actor in (self.requester, self.approver):
            self.assertEqual(self.w.get_change(self.db, actor, ident), pending)
        self.assertEqual(self.submit(), pending)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.prefix WHERE vrf = %s", (self.vrf,)).fetchone(), (2,))
        self.denied(409, "IDEMPOTENCY_CONFLICT", self.w.submit, self.requester,
                    dict(self.delegate, ticket="other"), self.key)
        other = replace(self.requester, subject="other", actions=frozenset({"request"}))
        self.denied(404, "NOT_FOUND", self.w.get_change, other, ident)
        self.assertNotEqual(self.w.submit(self.db, other, self.delegate, self.key)["change_id"], ident)
        self.denied(422, "INVALID_INPUT", self.w.submit, self.requester, self.delegate, "no")
        self.denied(422, "INVALID_INPUT", self.w.get_change, self.approver, "no")
        self.denied(404, "NOT_FOUND", self.w.get_change, self.approver, str(uuid4()))

    def test_recheck(self):
        pending = self.submit()
        limited = replace(self.requester, codes=frozenset({self.source, self.child}))
        self.denied(404, "NOT_FOUND", self.w.submit, limited, self.delegate, self.key)
        self.denied(404, "NOT_FOUND", self.w.get_change, limited, pending["change_id"])
        self.denied(403, "FORBIDDEN", self.w.submit, self.approver, self.delegate, self.key)
        self.db.execute("""UPDATE ipam.prefix SET department_code = %s
                           WHERE vrf = %s AND network = '192.0.2.0/24'""", (self.target, self.vrf))
        changed = replace(self.requester, codes=frozenset({self.target, self.child}))
        self.denied(404, "NOT_FOUND", self.w.submit, changed, self.delegate, self.key)
        self.denied(404, "NOT_FOUND", self.w.get_change, changed, pending["change_id"])

    def approve(self, change):
        return self.w.approve(self.db, self.approver, change["change_id"], change["diff_hash"])

    def test_approval_guards(self):
        change = self.submit()
        ident, token = change["change_id"], change["diff_hash"]
        self.denied(403, "SELF_APPROVAL", self.w.approve, self.requester, ident, token)
        self.denied(403, "FORBIDDEN", self.w.approve,
                    replace(self.approver, actions=frozenset({"request"})), ident, token)
        self.denied(404, "NOT_FOUND", self.w.approve,
                    replace(self.approver, codes=frozenset({self.source, self.child})), ident, token)
        self.denied(409, "DIFF_MISMATCH", self.w.approve, self.approver, ident, "0" * 64)
        self.denied(422, "INVALID_INPUT", self.w.approve, self.approver, ident, "invalid")
        self.db.execute("""UPDATE ipam.change_request SET requested_at = now() - interval '1 hour',
                           expires_at = now() WHERE change_id = %s""", (ident,))
        self.denied(409, "APPROVAL_EXPIRED", self.w.approve, self.approver, ident, token)
        self.assertEqual(self.w.get_change(self.db, self.approver, ident)["status"], "PENDING")
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.prefix WHERE vrf = %s", (self.vrf,)).fetchone(), (2,))

    def test_approval_clock_cannot_retreat_during_a_write(self):
        from unittest.mock import patch

        run = self.db.execute
        # The first Sunday in November has two local 01:00 hours. Use the
        # fixture year so the delegation and its history are already in force.
        (now,), = run('SELECT now()').fetchall()
        november = datetime(now.year, 11, 1, 6, tzinfo=UTC)
        start = november + timedelta(days=6 - november.weekday())
        run('''SET LOCAL TIME ZONE 'America/New_York';
               CREATE SCHEMA test_decision;
               CREATE FUNCTION test_decision.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$
                   SELECT current_setting('test_decision.at')::timestamptz $$;
               SET LOCAL search_path=test_decision,pg_catalog,public''')

        def clock(micros):
            at = start + timedelta(microseconds=micros)
            run("SELECT set_config('test_decision.at',%s,true)", (at.isoformat(),))

        apply = self.w.apply

        def record(*args):
            clock(event)
            result = apply(*args)
            clock(finish)
            return result

        clock(0)
        change = self.submit()
        first = -3_600_000_000  # 01:00 EDT, one hour before 01:00 EST.
        for decision, event, finish in ((-1, 0, 0), (1, 0, 2), (1, 2, 1),
                                        (first, 0, 0), (0, first, 0), (0, 0, first)):
            with self.subTest(times=(decision, event, finish)), self.db.transaction(force_rollback=True):
                clock(decision)
                with patch.object(self.w, 'apply', record):
                    self.denied(503, 'CLOCK_SKEW', self.w.approve, self.approver,
                                change['change_id'], change['diff_hash'])
                # Check inside the caller transaction, before its own rollback.
                self.assertEqual(self.w.get_change(self.db, self.approver, change['change_id']), change)
                self.assertEqual(run('SELECT version FROM ipam.policy_history WHERE vrf=%s',
                                     (self.vrf,)).fetchall(), [(1,)])
                self.assertEqual(run('SELECT id FROM ipam.audit WHERE policy_vrf=%s', (self.vrf,)).fetchall(), [])
                self.assertEqual(run("SELECT audit_id FROM ipam.outbox WHERE event->>'trace_id'=%s",
                                     (change['change_id'],)).fetchall(), [])

        # A forward step from the end of 01:59 EDT to 01:00 EST is valid.
        with self.db.transaction(force_rollback=True):
            clock(-1)
            earlier = self.submit(key=str(uuid4()))
            clock(0)
            self.assertEqual(self.approve(earlier)['as_of'], change['as_of'])

        clock(0)  # Equality is legal at every checkpoint, even for an applied replay.
        result = self.approve(change)
        self.assertEqual(result['as_of'], change['as_of'])
        self.assertEqual(self.audit(result)[2]['recorded_at'], result['as_of'])
        clock(-1)
        self.assertEqual(self.approve(change), result)

    def test_delegation(self):
        change = self.submit()
        result = self.approve(change)
        ident = change["change_id"]
        self.assertEqual(result, dict(change, status="APPLIED", as_of=result["as_of"],
                                      audit_id=result["audit_id"]))
        self.assertIsInstance(result["audit_id"], int)
        self.assertEqual(self.approve(change), result)
        self.assertEqual(self.submit(), result)
        self.assertEqual(self.w.get_change(self.db, self.requester, ident), result)
        self.denied(404, "NOT_FOUND", self.w.approve,
                    replace(self.approver, codes=frozenset({self.target, self.child})),
                    ident, change["diff_hash"])
        self.denied(409, "DIFF_MISMATCH", self.w.approve, self.approver, ident, "0" * 64)
        instant = datetime.fromisoformat(result["as_of"])
        run = self.db.execute
        self.assertEqual(run("""SELECT department_code, valid_from = %s, valid_to = %s
                               FROM ipam.prefix WHERE vrf = %s AND network = '192.0.2.0/24'
                               ORDER BY valid_from""", (instant, instant, self.vrf)).fetchall(),
                         [(self.source, False, True), (self.target, True, None)])
        self.assertEqual(run("""SELECT version, valid_from = %s, valid_to = %s
                               FROM ipam.policy_history WHERE vrf = %s ORDER BY version""",
                             (instant, instant, self.vrf)).fetchall(), [(1, False, True), (2, True, None)])
        self.assertEqual(run("""SELECT count(*) FILTER (WHERE department_code = %s),
                                      count(*) FILTER (WHERE department_code = %s),
                                      max(address_version), min(policy_version)
                               FROM ipam.inventory_at(%s, '192.0.2.0/24', %s)""",
                             (self.target, self.child, self.vrf, instant)).fetchone(), (126, 130, 0, 2))
        before, after, event = self.audit(result)
        self.assertEqual((before["department_code"], after["department_code"]),
                         (self.source, self.target))
        self.assertEqual((event["affected_cidr"], event["version"]), (self.delegate["cidr"], 2))
        self.assertEqual(run("SELECT count(*) FROM ipam.audit WHERE policy_vrf = %s",
                             (self.vrf,)).fetchone(), (1,))

    def audit(self, change):
        before, after, actor, reason, event, published = self.db.execute("""
            SELECT a.before_data, a.after_data, a.actor, a.reason, o.event, o.published_at
            FROM ipam.audit a JOIN ipam.outbox o ON o.audit_id = a.id WHERE a.id = %s
        """, (change["audit_id"],)).fetchone()
        self.assertIsNone(published)
        self.assertEqual((actor, reason), (self.approver.subject, change["payload"]["reason"]))
        self.assertEqual(after["requester"], self.requester.subject)
        self.assertEqual(after["ticket"], change["payload"]["ticket"])
        self.assertEqual(after["diff_hash"], change["diff_hash"])
        self.assertEqual(event["vrf"], self.vrf)
        self.assertEqual(event["trace_id"], change["change_id"])
        self.assertEqual(event["effective_at"], change['payload'].get('valid_from', change["as_of"]))
        self.assertEqual(set(event), {"event_id", "schema_version", "subject_type", "subject_id",
                                      "version", "vrf", "affected_cidr", "effective_at",
                                      "recorded_at", "trace_id"})
        return before, after, event

    def test_approval_conflict(self):
        change = self.submit()
        self.db.execute("UPDATE ipam.address SET version = 1 WHERE vrf = %s AND ip = '192.0.2.8'",
                        (self.vrf,))
        self.denied(409, "DIFF_MISMATCH", self.w.approve, self.approver,
                    change["change_id"], change["diff_hash"])
        self.db.execute("UPDATE ipam.policy_history SET version = 2 WHERE vrf = %s", (self.vrf,))
        self.denied(409, "VERSION_CONFLICT", self.w.approve, self.approver,
                    change["change_id"], change["diff_hash"])
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.prefix WHERE vrf = %s", (self.vrf,)).fetchone(), (2,))

    def test_address_input(self):
        for bad in ({"address_version": 1.0}, {"address_version": False}, {"purpose": " "},
                    {"ip": "192.0.2.5/32"}, {"ip": "::1"}, {"action": "RELEASE"},
                    {"action": "RESERVE"}, {"department_code": None},
                    {"valid_to": "2030-01-01T00:00:00"}, {"valid_to": "2030-01-01T12:00:00+09:00"},
                    {"valid_to": "2020-12-01T00:00:00Z"}, {"valid_to": "2030-02-30T00:00:00Z"}):
            with self.subTest(bad=bad):
                self.denied(422, "INVALID_INPUT", self.w.submit, self.requester,
                            {**self.assign, **bad}, self.key)
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.change_request WHERE request_key = %s", (self.key,)
        ).fetchone(), (0,))

    def seen(self):
        self.db.execute("""INSERT INTO ipam.last_observation(address_id, source, seen_at)
                           SELECT id, 'flow', now() FROM ipam.address WHERE vrf = %s AND ip = %s""",
                        (self.vrf, self.assign["ip"]))

    def test_unsafe(self):
        self.denied(409, "COVERAGE_GAP", self.w.submit, self.requester, self.assign, self.key)
        self.seen()
        self.denied(409, "RECENT_EVIDENCE", self.w.submit, self.requester, self.assign, self.key)
        self.denied(409, "VERSION_CONFLICT", self.w.preview, self.requester,
                    dict(self.assign, address_version=1))
        self.denied(409, "NOT_FREE", self.w.preview, self.requester,
                    dict(self.assign, ip="192.0.2.0"))
        self.denied(409, "NOT_RELEASABLE", self.w.preview, self.requester,
                    self.release("192.0.2.0", 0))
        self.denied(409, "COVERAGE_GAP", self.w.preview, self.requester,
                    self.release("192.0.2.2", 0))
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.change_request WHERE request_key = %s", (self.key,)
        ).fetchone(), (0,))

    def release(self, ip, version):
        return {
            "action": "RELEASE",
            "checks": "ASSET_DNS_SECURITY",
            "vrf": self.vrf,
            "ip": ip,
            "address_version": version,
            "policy_version": 1,
            "reason": "decommissioned",
            "ticket": "CHG-3",
        }

    def quiet(self):
        self.db.execute("""INSERT INTO ipam.observation_scope(scope_id, vrf, network, source, freshness_seconds)
                           VALUES (%s, %s, '192.0.2.0/24', 'flow', 300)""", (self.vrf, self.vrf))
        self.db.execute("""INSERT INTO ipam.coverage_interval
                           (scope_id, start_at, end_at, completed_at, quality, reason)
                           VALUES (%s, now() - interval '31 days', now(), now(), 'COMPLETE', 'OK')""",
                        (self.vrf,))

    def test_assignment(self):
        self.quiet()
        preview = self.w.preview(self.db, self.requester, self.assign)
        change = self.submit(self.assign)
        self.assertEqual((change["diff_hash"], change["affected_count"]), (preview["diff_hash"], 1))
        competing = self.submit(self.assign, str(uuid4()))
        result = self.approve(change)
        self.assertEqual(self.approve(change), result)
        self.assertEqual(self.submit(self.assign), result)
        self.denied(409, "VERSION_CONFLICT", self.w.approve, self.approver,
                    competing["change_id"], competing["diff_hash"])
        before, after, event = self.audit(result)
        self.assertEqual((before["allocation"], after["allocation"]), ("FREE", "ASSIGNED"))
        self.assertEqual((event["affected_cidr"], event["version"]), ("192.0.2.5/32", 1))
        self.assertEqual(self.address(), (1, "ASSIGNED", self.target))
        release = self.release(self.assign["ip"], 1)
        self.denied(404, "NOT_FOUND", self.w.preview,
                    replace(self.requester, codes=frozenset({self.target})), release)
        released = self.approve(self.submit(release, str(uuid4())))
        self.assertEqual(self.address(), (2, "BLOCKED", self.target))
        before, after, event = self.audit(released)
        self.assertEqual((before["allocation"], after["allocation"]), ("ASSIGNED", "BLOCKED"))
        self.assertEqual((after['release_id'], after['checks']), (released['change_id'], release['checks']))
        self.assertEqual(datetime.fromisoformat(after['eligible_at']) - datetime.fromisoformat(released['as_of']),
                         timedelta(hours=24))
        self.assertEqual(self.db.execute("""
            SELECT purpose, department_code, valid_from, valid_to FROM ipam.allocation l
            JOIN ipam.address a ON a.id = l.address_id WHERE a.vrf = %s AND a.ip = %s AND l.state='ASSIGNED'
        """, (self.vrf, self.assign["ip"])).fetchall(),
            [(self.assign["purpose"], self.target, datetime.fromisoformat(result["as_of"]),
              datetime.fromisoformat(released["as_of"]))])

    def address(self):
        return self.db.execute("""
            SELECT version, allocation, department_code FROM ipam.current_address
            WHERE vrf = %s AND ip = %s
        """, (self.vrf, self.assign["ip"])).fetchone()

    def test_reservation(self):
        self.quiet()
        end = datetime.now(UTC) + timedelta(hours=1)
        body = dict(self.assign, action="RESERVE", valid_to=end.isoformat().replace("+00:00", "Z"))
        result = self.approve(self.submit(body))
        self.audit(result)
        self.assertEqual(self.address(), (1, "RESERVED", self.target))
        self.assertEqual(self.db.execute("""
            SELECT allocation FROM ipam.inventory_at(%s, '192.0.2.5/32', %s)
        """, (self.vrf, end)).fetchone(), ("FREE",))
        self.denied(409, "NOT_FREE", self.w.preview, self.requester,
                    dict(self.assign, address_version=1))

    def test_last_minute_safety(self):
        self.quiet()
        change = self.submit(self.assign)
        args = self.approver, change["change_id"], change["diff_hash"]
        self.db.execute("""INSERT INTO ipam.allocation(address_id, state, valid_from)
                           SELECT id, 'RESERVED', now() + interval '7 days' FROM ipam.address
                           WHERE vrf = %s AND ip = %s""", (self.vrf, self.assign["ip"]))
        self.denied(409, "NOT_FREE", self.w.approve, *args)
        self.db.execute("""DELETE FROM ipam.allocation WHERE address_id =
                           (SELECT id FROM ipam.address WHERE vrf = %s AND ip = %s)""",
                        (self.vrf, self.assign["ip"]))
        self.db.execute("DELETE FROM ipam.coverage_interval WHERE scope_id = %s", (self.vrf,))
        self.denied(409, "COVERAGE_GAP", self.w.approve, *args)
        self.seen()
        self.denied(409, "RECENT_EVIDENCE", self.w.approve, *args)
        self.assertEqual(self.address(), (0, "FREE", self.source))
        self.assertIsNone(self.submit(self.assign)["audit_id"])

    def test_expiring_reservation(self):
        self.quiet()
        end = datetime.now(UTC) + timedelta(minutes=3)
        body = dict(self.assign, action="RESERVE", valid_to=end.isoformat().replace("+00:00", "Z"))
        self.assertEqual(datetime.fromisoformat(self.submit(body)["expires_at"]), end)

    def test_hidden_owner(self):
        run = self.db.execute
        run("""INSERT INTO ipam.prefix(vrf, network, department_code, valid_from)
               VALUES (%s, '192.0.2.0/25', %s, now() - interval '1 day')""",
            (self.vrf, self.child))
        limited = replace(self.requester, codes=frozenset({self.child, self.target}))
        self.denied(404, "NOT_FOUND", self.w.preview, limited, self.delegate)
        change = self.submit()
        run("""UPDATE ipam.prefix SET department_code = %s
               WHERE vrf = %s AND network = '192.0.2.0/24'""", (self.child, self.vrf))
        self.denied(409, "DIFF_MISMATCH", self.w.approve, self.approver,
                    change["change_id"], change["diff_hash"])
        self.denied(404, "NOT_FOUND", self.w.submit, limited, self.delegate, self.key)

    def test_scheduled_prefix(self):
        self.db.execute("""INSERT INTO ipam.prefix(vrf, network, department_code, valid_from)
                           VALUES (%s, '192.0.2.0/26', %s, now() + interval '1 day')""",
                        (self.vrf, self.child))
        self.denied(409, "VERSION_CONFLICT", self.w.preview, self.requester,
                    dict(self.delegate, cidr="192.0.2.0/26"))

    def test_outbox_failure(self):
        change = self.submit()
        # A trigger may silently suppress a write without raising a SQL error.
        self.db.execute("""CREATE FUNCTION pg_temp.skip_event() RETURNS trigger
                           LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$""")
        self.db.execute("""CREATE TRIGGER skip_event BEFORE INSERT ON ipam.outbox
                           FOR EACH ROW EXECUTE FUNCTION pg_temp.skip_event()""")
        self.denied(503, "WRITE_FAILED", self.w.approve, self.approver,
                    change["change_id"], change["diff_hash"])
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.audit WHERE policy_vrf = %s", (self.vrf,)).fetchone(), (0,))
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.prefix WHERE vrf = %s", (self.vrf,)).fetchone(), (2,))
        self.assertEqual(self.submit(), change)

    def test_locks(self):
        import psycopg

        change = self.submit()
        with psycopg.connect("") as other:
            other.execute("""LOCK TABLE ipam.address, ipam.prefix, ipam.policy_history,
                             ipam.allocation, ipam.last_observation, ipam.observation_event,
                             ipam.observation_scope, ipam.observation_legacy, ipam.coverage_interval
                             IN ROW EXCLUSIVE MODE NOWAIT""")
        self.approve(change)
        for table in ("address", "allocation", "policy_history", "prefix", "last_observation",
                      "observation_event", "observation_scope", "observation_legacy", "coverage_interval"):
            with (self.subTest(table=table), psycopg.connect("") as other,
                  self.assertRaises(psycopg.errors.LockNotAvailable), other.transaction()):
                other.execute(psycopg.sql.SQL(
                    "LOCK TABLE ipam.{} IN ROW EXCLUSIVE MODE NOWAIT"
                ).format(psycopg.sql.Identifier(table)))

    def test_failed_allocation_never_advances_version(self):
        self.quiet()
        change = self.submit(self.assign)
        self.db.execute("""CREATE FUNCTION pg_temp.skip_allocation() RETURNS trigger
                           LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$""")
        self.db.execute("""CREATE TRIGGER skip_allocation BEFORE INSERT ON ipam.allocation
                           FOR EACH ROW EXECUTE FUNCTION pg_temp.skip_allocation()""")
        self.denied(503, "WRITE_FAILED", self.w.approve, self.approver,
                    change["change_id"], change["diff_hash"])
        self.assertEqual(self.address(), (0, "FREE", self.source))
        self.assertEqual(self.submit(self.assign), change)

    def test_split_delegation(self):
        change = self.submit(dict(self.delegate, cidr="192.0.2.4/30"))
        self.assertEqual(self.approve(change)["affected_count"], 4)
        self.assertEqual(self.db.execute("""
            SELECT count(*) FROM ipam.current_address WHERE vrf = %s AND department_code = %s
        """, (self.vrf, self.target)).fetchone(), (4,))

    def test_address_policy_conflict(self):
        self.quiet()
        change = self.submit(self.assign)
        self.approve(self.submit(self.delegate, str(uuid4())))
        self.denied(409, "VERSION_CONFLICT", self.w.approve, self.approver,
                    change["change_id"], change["diff_hash"])
        self.assertEqual(self.address(), (0, "FREE", self.target))

    def test_current_scope_before_hash(self):
        change = self.submit()
        # A different new owner is outside both submit-time and current target claims.
        code = "D" + self.vrf
        self.db.execute("INSERT INTO ipam.department (code, name) VALUES (%s, %s)", (code, code))
        self.db.execute("""INSERT INTO ipam.department_history(code, name, valid_from)
                           VALUES (%s, %s, now() - interval '1 year')""", (code, code))
        self.db.execute("""UPDATE ipam.prefix SET department_code = %s
                           WHERE vrf = %s AND network = '192.0.2.128/25'""", (code, self.vrf))
        limited = replace(self.approver, codes=frozenset({self.child, self.source, self.target}))
        self.denied(404, "NOT_FOUND", self.w.approve, limited, change["change_id"], "0" * 64)

    def test_unsafe_snapshot_cannot_approve(self):
        import psycopg

        self.quiet()
        change = self.submit(self.assign)
        self.db.commit()
        self.addCleanup(self.remove_committed_vrf)
        self.db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        self.assertEqual(self.address()[1], 'FREE')
        with psycopg.connect() as other:
            other.execute("""INSERT INTO ipam.last_observation(address_id, source, seen_at)
                             SELECT id, 'flow', now() FROM ipam.address WHERE vrf=%s AND ip=%s""",
                          (self.vrf, self.assign['ip']))
        self.denied(503, 'UNSAFE_TRANSACTION', self.w.approve, self.approver,
                    change['change_id'], change['diff_hash'])
        self.assertEqual(self.address()[1], 'FREE')

    def test_inflight_ingest_finishes_before_approval_and_blocks_assignment(self):
        import psycopg

        self.quiet()
        change = self.submit(self.assign)
        self.db.commit()
        self.addCleanup(self.remove_committed_vrf)
        with ThreadPoolExecutor(max_workers=1) as pool, psycopg.connect() as ingest:
            ingest.execute("SET LOCAL lock_timeout='750ms'")
            ingest.execute('LOCK TABLE ipam.observation_event IN ROW EXCLUSIVE MODE')
            self.db.execute("SET LOCAL statement_timeout='6s'")
            pending = pool.submit(self.approve, change)
            deadline = monotonic() + 3
            while not ingest.execute('SELECT pg_backend_pid() = ANY(pg_blocking_pids(%s))',
                                     (self.db.info.backend_pid,)).fetchone()[0]:
                self.assertLess(monotonic(), deadline)
                sleep(.01)
            ingest.execute("""INSERT INTO ipam.observation_event(address_id,source,event_id,observed_at,scope_id)
                              SELECT id,'flow',%s,now(),%s FROM ipam.address WHERE vrf=%s AND ip=%s""",
                           (self.vrf, self.vrf, self.vrf, self.assign['ip']))
        with self.assertRaisesRegex(self.w.ChangeError, 'RECENT_EVIDENCE'):
            pending.result()
        self.assertEqual(self.address()[1], 'FREE')

    def test_racing_submissions_and_approvals(self):
        import psycopg

        self.db.commit()
        self.addCleanup(self.remove_committed_vrf)

        def race(fn, first, second):
            gate = Barrier(2)

            def execute(arg):
                with psycopg.connect("") as db:
                    db.execute("SET LOCAL statement_timeout = '15s'")
                    gate.wait(timeout=10)
                    try:
                        return fn(db, arg)
                    except self.w.ChangeError as exc:
                        return exc.code

            with ThreadPoolExecutor(max_workers=2) as pool:
                return list(pool.map(execute, (first, second)))

        def request(db, key):
            return self.w.submit(db, self.requester, self.delegate, key)

        def approve(db, change):
            return self.w.approve(db, self.approver, change["change_id"], change["diff_hash"])

        first, retry = race(request, self.key, self.key)
        self.assertEqual(first, retry)
        second = request(self.db, str(uuid4()))
        self.db.commit()
        results = race(approve, first, second)
        self.assertEqual(results.count("VERSION_CONFLICT"), 1)
        index = next(i for i, response in enumerate(results) if isinstance(response, dict))
        winner = (first, second)[index]
        self.assertEqual(race(approve, winner, winner), [results[index]] * 2)
        self.assertEqual(self.db.execute("""
            SELECT count(*) FROM ipam.audit a JOIN ipam.outbox o ON a.id = o.audit_id
            JOIN ipam.change_request c ON c.audit_id = a.id WHERE a.policy_vrf = %s
        """, (self.vrf,)).fetchone(), (1,))

    def remove_committed_vrf(self):
        self.db.rollback()
        run = self.db.execute
        run("DELETE FROM ipam.change_request WHERE payload->>'vrf' = %s", (self.vrf,))
        run("DELETE FROM ipam.observation_event WHERE scope_id=%s", (self.vrf,))
        run("DELETE FROM ipam.last_observation WHERE address_id IN (SELECT id FROM ipam.address WHERE vrf=%s)",
            (self.vrf,))
        run("DELETE FROM ipam.coverage_interval WHERE scope_id=%s", (self.vrf,))
        run("DELETE FROM ipam.observation_scope WHERE scope_id=%s", (self.vrf,))
        run("DELETE FROM ipam.outbox WHERE audit_id IN (SELECT id FROM ipam.audit WHERE policy_vrf = %s)",
            (self.vrf,))
        run("DELETE FROM ipam.audit WHERE policy_vrf = %s", (self.vrf,))
        run("DELETE FROM ipam.prefix WHERE vrf = %s", (self.vrf,))
        run("DELETE FROM ipam.policy_history WHERE vrf = %s", (self.vrf,))
        run("DELETE FROM ipam.allocation WHERE address_id IN (SELECT id FROM ipam.address WHERE vrf = %s)",
            (self.vrf,))
        run("DELETE FROM ipam.address_lifecycle WHERE address_id IN (SELECT id FROM ipam.address WHERE vrf = %s)",
            (self.vrf,))
        run("DELETE FROM ipam.address WHERE vrf = %s", (self.vrf,))
        run("DELETE FROM ipam.vrf WHERE vrf = %s", (self.vrf,))
        codes = [self.source, self.child, self.target]
        run("DELETE FROM ipam.department_history WHERE code = ANY(%s)", (codes,))
        run("DELETE FROM ipam.department WHERE code = ANY(%s)", (codes,))
        self.db.commit()

    def test_versions_exhausted(self):
        self.quiet()
        last = 2**63 - 1
        self.db.execute("UPDATE ipam.address SET version = %s WHERE vrf = %s AND ip = %s",
                        (last, self.vrf, self.assign["ip"]))
        self.denied(409, "VERSION_CONFLICT", self.w.preview, self.requester,
                    dict(self.assign, address_version=last))
        self.db.execute("UPDATE ipam.policy_history SET version = %s WHERE vrf = %s",
                        (last, self.vrf))
        self.denied(409, "VERSION_CONFLICT", self.w.preview, self.requester,
                    dict(self.delegate, policy_version=last))

    def test_preview(self):
        result = self.w.preview(self.db, self.requester, self.delegate)
        self.assertEqual(result, {
            "as_of": result["as_of"],
            "status": "PREVIEW",
            "change_id": None,
            "expires_at": None,
            "audit_id": None,
            "payload": self.delegate,
            "requester": self.requester.subject,
            "diff_hash": result["diff_hash"],
            "affected_count": 126,
        })
        self.assertTrue(result["as_of"].endswith("Z"))
        self.assertRegex(result["diff_hash"], r"^[a-f0-9]{64}$")
        self.assertEqual(json.loads(json.dumps(result)), result)
        again = self.w.preview(self.db, self.requester, dict(reversed(self.delegate.items())))
        self.assertEqual(again["diff_hash"], result["diff_hash"])
        other = self.w.preview(self.db, self.requester, dict(self.delegate, reason="other"))
        self.assertNotEqual(other["diff_hash"], result["diff_hash"])
        self.assertEqual(self.db.execute(
            "SELECT count(*) FROM ipam.prefix WHERE vrf = %s", (self.vrf,)).fetchone(), (2,))
