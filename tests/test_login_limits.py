"""Password work and the PostgreSQL login ledger, independent of HTTP and sessions."""
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier, Event, current_thread
from time import monotonic
from unittest.mock import patch
from uuid import UUID, uuid4

from argon2 import PasswordHasher, extract_parameters
from argon2.exceptions import HashingError, VerifyMismatchError
from argon2.profiles import RFC_9106_LOW_MEMORY

from api.inputs import Problem

INVALID = (None, b'not plain text', 123, '', 'x' * 11, 'x' * 129, '🔒' * 129,
           ' \t\n\u3000' * 3, 'not-valid-text\0', 'not-valid-text\ud800')


class PasswordTests(unittest.TestCase):
    def test_new_password_policy_precedes_expensive_work(self):
        from auth import passwords

        with patch.object(PasswordHasher, 'hash') as hashing:
            for value in INVALID:
                with self.assertRaises(Problem) as caught:
                    passwords.encode(value)
                self.assertEqual((caught.exception.status, caught.exception.code), (422, 'PASSWORD_POLICY'))
                self.assertEqual(str(caught.exception), 'PASSWORD_POLICY')
                self.assertIsNone(caught.exception.__context__)
            hashing.assert_not_called()

    def test_salted_argon2id_preserves_password_exactly(self):
        from auth import passwords

        for value in (' ' + 'x' * 10 + ' ', '🔒' * 128):
            encoded = passwords.encode(value)
            self.assertEqual(extract_parameters(encoded), RFC_9106_LOW_MEMORY)
            self.assertNotEqual(encoded, passwords.encode(value))
            self.assertTrue(PasswordHasher().verify(encoded, value))
            self.assertIs(passwords.verify(encoded, value), True)
            self.assertIs(passwords.verify(encoded, value[:-1] + '!'), False)

    def test_absent_or_malformed_always_costs_one_safe_dummy_verification(self):
        from auth import passwords

        value = 'synthetic login fixture'
        encoded = passwords.encode(value)
        malformed = (None, '', b'bad', 'x' * 10000, encoded + '\0', encoded[:-1] + 'B',
                     encoded.replace('65536', '99999999'), encoded.replace('t=3', 't=4'),
                     encoded.replace('p=4', 'p=8'), encoded.replace('argon2id', 'argon2i'))
        # Even a matching dummy must never authenticate. Do not pass unbounded
        # parameters to the native library while testing this guard.
        with patch.object(PasswordHasher, 'verify', return_value=True) as verifier:
            self.assertIs(passwords.verify(None, value), False)
            dummy = verifier.call_args.args[0]
            self.assertNotEqual(encoded, dummy)
            self.assertEqual(extract_parameters(dummy), extract_parameters(encoded))
            for record, candidate in ([(record, value) for record in malformed] +
                                      [(encoded, candidate) for candidate in INVALID]):
                verifier.reset_mock()
                self.assertIs(passwords.verify(record, candidate), False)
                verifier.assert_called_once()
                target, data = verifier.call_args.args
                self.assertEqual(target, dummy)
                self.assertLessEqual(len(data), 512)
        with self.assertRaises(VerifyMismatchError):
            PasswordHasher().verify(dummy, value)
        self.assertIs(passwords.verify(None, value), False)
        self.assertIs(passwords.verify(encoded, 'not-valid-text\ud800'), False)

    def test_two_slots_shared_by_encoding_and_dummy_work_without_waiting(self):
        from auth import passwords

        value = 'synthetic login fixture'
        owner = current_thread()
        entered, release = Barrier(3, timeout=5), Event()

        def hold(*args):
            self.assertIsNot(current_thread(), owner, 'third call reached Argon2')
            entered.wait()
            self.assertTrue(release.wait(5))

        with (patch.object(PasswordHasher, 'hash', side_effect=hold),
              patch.object(PasswordHasher, 'verify', side_effect=hold),
              ThreadPoolExecutor(max_workers=2) as pool):
            writing = pool.submit(passwords.encode, value)
            checking = pool.submit(passwords.verify, None, value)
            try:
                entered.wait()
                for fn, args in ((passwords.encode, (value,)), (passwords.verify, (None, None))):
                    with self.assertRaises(Problem) as caught:
                        fn(*args)
                    self.assertEqual((caught.exception.status, caught.exception.code), (429, 'AUTH_BUSY'))
            finally:
                release.set()
            writing.result()
            self.assertIs(checking.result(), False)
        self.assertTrue(passwords.verify(passwords.encode(value), value))

    def test_native_resource_errors_are_sanitized_and_release_the_slot(self):
        from auth import passwords

        value = 'synthetic login fixture'
        with (patch.object(PasswordHasher, 'hash', side_effect=HashingError(value)),
              patch.object(PasswordHasher, 'verify', side_effect=MemoryError(value))):
            for fn, args in ((passwords.encode, (value,)), (passwords.verify, (None, value))):
                with self.assertRaises(Problem) as caught:
                    fn(*args)
                self.assertEqual((caught.exception.status, str(caught.exception)), (429, 'AUTH_BUSY'))
                self.assertIsNone(caught.exception.__context__)
        self.assertTrue(passwords.verify(passwords.encode(value), value))


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class AttemptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        from ops import accounts
        from tests.test_pools import sandbox

        cls.enterClassContext(sandbox())
        cls.connect = staticmethod(psycopg.connect)
        with cls.connect() as db:
            accounts.install(db, local=True)

    def setUp(self):
        self.db = self.enterContext(self.connect())
        self.db.execute('TRUNCATE ipam.login_attempt')
        self.db.commit()

    def test_caller_owns_reservation_and_finalization_transactions(self):
        from auth.attempts import finish, reserve

        db = self.db
        name, ip = 'SyntheticUser', '192.0.2.15'
        key = reserve(db, name, ip)
        self.assertIsInstance(key, UUID)
        with self.connect() as other:
            self.assertEqual(other.execute('SELECT count(*) FROM ipam.login_attempt').fetchone(), (0,))
            db.commit()
            row, = other.execute('SELECT * FROM ipam.login_attempt').fetchall()
            self.assertIn(key, row)
            self.assertNotIn(name.casefold(), str(row).casefold())
            self.assertNotIn(ip, str(row))
            self.assertEqual([len(v) for v in row if isinstance(v, bytes)], [32, 32])
        self.assertIs(finish(db, key, True), True)
        db.rollback()
        self.assertIs(finish(db, key, False), True)
        db.commit()
        self.assertIs(finish(db, key, True), False)
        self.assertIs(finish(db, uuid4(), False), False)
        next_key = reserve(db, name, ip)
        self.assertIs(finish(db, next_key, True), True)
        self.assertIs(finish(db, next_key, False), False)
        self.assertEqual(db.execute('SELECT attempt_id FROM ipam.login_attempt').fetchall(), [(key,)])

    def test_normalized_username_counts_failures_and_inflight_across_sources(self):
        from auth.attempts import finish, reserve

        db = self.db
        for i in range(10):
            key = reserve(db, ' SampleUser ' if i % 2 else 'sampleuser', f'192.0.2.{i}')
            self.assertIsInstance(key, UUID)
            if i % 2 == 0:
                self.assertIs(finish(db, key, False), True)
        self.assertIsNone(reserve(db, 'SAMPLEUSER', '192.0.2.12'))
        self.assertIsInstance(reserve(db, 'other', '192.0.2.12'), UUID)
        self.assertIs(finish(db, key, True), True)
        self.assertIsInstance(reserve(db, 'sampleuser', '192.0.2.14'), UUID)
        self.assertIsNone(reserve(db, 'sampleuser', '192.0.2.15'))

    def test_source_budget_shared_across_names_and_address_spellings(self):
        from auth.attempts import finish, reserve

        db = self.db
        for i in range(50):
            key = reserve(db, f'user{i}', '192.0.2.50' if i % 2 else '::ffff:c000:232')
            self.assertIsInstance(key, UUID)
            if i % 2 == 0:
                self.assertIs(finish(db, key, False), True)
        self.assertIsNone(reserve(db, 'new', '::ffff:192.0.2.50'))
        self.assertIsInstance(reserve(db, 'new', '192.0.2.51'), UUID)
        self.assertEqual(db.execute('SELECT count(*) FROM ipam.login_attempt').fetchone(), (51,))

    def test_pending_deadline_and_rolling_window_are_exclusive(self):
        from auth.attempts import finish, reserve

        db = self.db
        start, = db.execute('SELECT clock_timestamp()').fetchone()
        tick = timedelta(microseconds=1)
        with patch('auth.attempts._now', return_value=start) as clock:
            keys = [reserve(db, 'name', '192.0.2.1') for _ in range(10)]
            db.commit()
            clock.return_value = start + timedelta(seconds=60) - tick
            self.assertIs(finish(db, keys[0], False), True)
            self.assertIsNone(reserve(db, 'name', '192.0.2.1'))
            clock.return_value += tick
            # No other request has pruned the stale reservations.
            self.assertIs(finish(db, keys[1], True), False)
            self.assertIs(finish(db, keys[2], False), False)
            newer = reserve(db, 'name', '192.0.2.1')
            self.assertIsInstance(newer, UUID)
            self.assertIs(finish(db, newer, False), True)
            self.assertIs(finish(db, keys[3], True), False)
            clock.return_value = start + timedelta(seconds=900) - tick
            for _ in range(8):
                self.assertIsInstance(reserve(db, 'name', '192.0.2.1'), UUID)
            self.assertIsNone(reserve(db, 'name', '192.0.2.1'))
            clock.return_value += tick
            self.assertIsInstance(reserve(db, 'name', '192.0.2.1'), UUID)
            self.assertIsNone(reserve(db, 'name', '192.0.2.1'))
            self.assertEqual(db.execute('SELECT attempt_id FROM ipam.login_attempt WHERE NOT pending').fetchall(),
                             [(newer,)])

    def wait_for_writer(self, other, future):
        deadline = monotonic() + 5
        while monotonic() < deadline:
            if future.done():
                self.fail(f'writer bypassed uncommitted competitor: {future.result()}')
            blocked, = self.db.execute('SELECT pg_backend_pid() = ANY(pg_blocking_pids(%s))',
                                       (other.info.backend_pid,)).fetchone()
            if blocked:
                return
        self.fail('did not observe writer contention')

    def test_final_global_slot_serializes_without_live_eviction(self):
        from auth.attempts import finish, reserve

        db = self.db
        db.execute('''INSERT INTO ipam.login_attempt(attempt_id, username_hash, source_hash, reserved_at, pending)
                      SELECT gen_random_uuid(), sha256(int4send(i)), sha256(int4send(-i)), clock_timestamp(), false
                      FROM generate_series(1, 9999) i''')
        db.commit()
        last = reserve(db, 'last', '192.0.2.1')
        self.assertIsInstance(last, UUID)
        with self.connect() as other, ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(reserve, other, 'blocked', '192.0.2.2')
            try:
                self.wait_for_writer(other, future)
            finally:
                db.commit()
            self.assertIsNone(future.result(timeout=5))
        self.assertIsNone(reserve(db, 'unrelated', '192.0.2.3'))
        self.assertEqual(db.execute('''SELECT count(*), count(*) FILTER (WHERE pending)
                                       FROM ipam.login_attempt''').fetchone(), (10000, 1))
        self.assertIs(finish(db, last, True), True)
        self.assertIsInstance(reserve(db, 'fresh', '192.0.2.2'), UUID)

    def test_waiting_finalizer_checks_expiry_after_lock(self):
        from auth.attempts import finish, reserve

        db = self.db
        key = reserve(db, 'waiting', '192.0.2.1')
        db.commit()
        start, = db.execute('SELECT reserved_at FROM ipam.login_attempt FOR UPDATE').fetchone()
        with (patch('auth.attempts._now', return_value=start) as clock,
              self.connect() as other, ThreadPoolExecutor(max_workers=1) as pool):
            future = pool.submit(finish, other, key, True)
            try:
                self.wait_for_writer(other, future)
                clock.return_value = start + timedelta(seconds=60)
            finally:
                db.commit()
            self.assertIs(future.result(timeout=5), False)

    def test_reject_unprotected_or_stale_snapshots(self):
        from auth.attempts import reserve

        self.db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        with self.connect(autocommit=True) as auto:
            for db in (auto, self.db):
                with self.assertRaises(Problem) as caught:
                    reserve(db, 'unsafe', '192.0.2.1')
                self.assertEqual((caught.exception.status, caught.exception.code), (429, 'AUTH_BUSY'))
            self.assertEqual(auto.execute('SELECT count(*) FROM ipam.login_attempt').fetchone(), (0,))
