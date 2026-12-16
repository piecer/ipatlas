"""Offline tests for the synthetic, single-process pilot only."""

import hashlib
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from auth import ADMIN_GROUP, Grant, Group, Principal, pilot
from auth.pilot import Broker

NONCE = 'ab' * 32


class BrokerTests(unittest.TestCase):
    def test_server_selected_subject_and_one_time_exchange(self):
        for subject in ('soc', 'security'):
            broker = Broker(subject)
            ticket = broker.issue(NONCE)
            session = broker.exchange(ticket, NONCE)
            self.assertIsInstance(session, str)
            self.assertNotEqual(session, ticket)
            self.assertIsNone(broker.exchange(ticket, NONCE))
            header = 'Bearer ' + session
            self.assertEqual(broker.subject(header), subject)
            self.assertTrue(broker.revoke(header))
            self.assertIsNone(broker.subject(header))
            self.assertFalse(broker.revoke(header))

    def test_only_exact_identities_and_nonces(self):
        for identity in ('access', 'manager', 'SOC', 'soc ', '', None, ['soc']):
            with self.assertRaises(ValueError):
                Broker(identity)
        broker = Broker('soc')
        ticket = broker.issue(NONCE)
        for bad in (None, [], b'a' * 64, NONCE.upper(), NONCE[:-1], NONCE + '1',
                    NONCE + '\n', '０' * 64, 'g' * 64, 'a' * 50000):
            with self.assertRaises(ValueError):
                broker.issue(bad)
            self.assertIsNone(broker.exchange(ticket, bad))
        self.assertIsNone(broker.exchange(ticket, '0' * 64))
        self.assertIsNotNone(broker.exchange(ticket, NONCE))

    def test_canonical_signed_claims_and_malformed_ticket(self):
        broker = Broker('security')
        with patch('auth.pilot.time.time', return_value=1700000000):
            ticket = broker.issue(NONCE)
            fields = ticket.split('.')
            self.assertEqual(fields[1:-1], ['ipatlas-simulator', 'ipatlas-read-pilot',
                                          'synthetic-02', '1700000000', '1700000060', NONCE])
            self.assertNotEqual(fields[0], broker.issue(NONCE).split('.')[0])
            for index, field in enumerate(fields):
                changed = fields.copy()
                changed[index] = ('1' if field[0] == '0' else '0') + field[1:]
                self.assertIsNone(broker.exchange('.'.join(changed), changed[6]))
            for bad in (None, b'', [], '', ticket[:-1], ticket + '.', ticket + '\n',
                        ticket + 'é', ticket + 'a' * 50000):
                self.assertIsNone(broker.exchange(bad, NONCE))
            self.assertIsNotNone(broker.exchange(ticket, NONCE))

    def test_identical_claims_have_independent_instance_signatures(self):
        first = Broker('soc')
        second = Broker('soc')
        with patch('auth.pilot.time.time', return_value=1700000000):
            with patch('auth.pilot.secrets.token_hex', return_value='a' * 32):
                one, two = first.issue(NONCE), second.issue(NONCE)
            self.assertEqual(one.rsplit('.', 1)[0], two.rsplit('.', 1)[0])
            self.assertNotEqual(one, two)
            self.assertIsNone(second.exchange(one, NONCE))
            self.assertIsNotNone(second.exchange(two, NONCE))

    def test_exact_bearer_only_and_digest_only_storage(self):
        broker = Broker('soc')
        ticket = broker.issue(NONCE)
        session = broker.exchange(ticket, NONCE)
        header = 'Bearer ' + session
        self.assertEqual(set(broker._sessions), {hashlib.sha256(session.encode()).digest()})
        for bad in (None, [], header.encode(), session, 'Bearer demo-soc', 'Bearer ' + ticket,
                    'bearer ' + session, 'Bearer  ' + session, ' ' + header, header + ' ',
                    header + '\n', header + ',' + header, header + 'a' * 50000, 'Bearer ' + 'é' * 64):
            self.assertIsNone(broker.subject(bad))
            self.assertFalse(broker.revoke(bad))
        self.assertIsNone(Broker('soc').subject(header))
        self.assertEqual(broker.subject(header), 'soc')

    def test_racing_exchanges_have_one_winner(self):
        broker = Broker('security')
        ticket = broker.issue(NONCE)
        start = Barrier(8, timeout=5)

        def race():
            start.wait()
            return broker.exchange(ticket, NONCE)

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(race) for _ in range(8)]
            sessions = [f.result() for f in futures]
        self.assertEqual(sessions.count(None), 7)
        self.assertEqual(broker.subject('Bearer ' + next(filter(None, sessions))), 'security')

    @patch('auth.pilot.time')
    def test_deadlines_are_exclusive_and_not_sliding(self, clock):
        clock.time.return_value = 1000
        clock.monotonic.return_value = 50
        broker = Broker('soc')
        ticket, expired = broker.issue(NONCE), broker.issue(NONCE)
        clock.time.return_value = 1059
        header = 'Bearer ' + broker.exchange(ticket, NONCE)
        clock.time.return_value = 1060
        self.assertIsNone(broker.exchange(expired, NONCE))
        clock.time.return_value = 1958
        self.assertEqual(broker.subject(header), 'soc')
        clock.time.return_value = 1959
        self.assertIsNone(broker.subject(header))
        self.assertFalse(broker.revoke(header))
        clock.time.return_value = 1958
        self.assertIsNone(broker.subject(header))

    @patch('auth.pilot.time')
    def test_future_assertions_and_frozen_wall_clock(self, clock):
        clock.time.return_value = 1000
        clock.monotonic.return_value = 100
        broker = Broker('soc')
        ticket = broker.issue(NONCE)
        clock.time.return_value = 999
        self.assertIsNone(broker.exchange(ticket, NONCE))
        clock.time.return_value = 1000
        ticket = broker.issue(NONCE)
        header = 'Bearer ' + broker.exchange(broker.issue(NONCE), NONCE)
        clock.monotonic.return_value = 160
        self.assertIsNone(broker.exchange(ticket, NONCE))
        clock.monotonic.return_value = 1000
        self.assertIsNone(broker.subject(header))

    @patch('auth.pilot.time')
    def test_capacity_reserved_until_expiry_or_revocation(self, clock):
        clock.time.return_value = 1000
        clock.monotonic.return_value = 1
        broker = Broker('soc')
        tickets = [broker.issue(NONCE) for _ in range(256)]
        with self.assertRaises(RuntimeError):
            broker.issue(NONCE)
        headers = ['Bearer ' + broker.exchange(t, NONCE) for t in tickets]
        with self.assertRaises(RuntimeError):
            broker.issue(NONCE)
        self.assertTrue(broker.revoke(headers[0]))
        broker.issue(NONCE)
        clock.time.return_value = 1060
        broker.issue(NONCE)
        self.assertEqual(broker.subject(headers[1]), 'soc')
        with self.assertRaises(RuntimeError):
            broker.issue(NONCE)
        clock.time.return_value = 1900
        self.assertIsInstance(broker.issue(NONCE), str)
        self.assertIsNone(broker.subject(headers[1]))

    def test_close_is_final_for_pending_and_active_tokens(self):
        broker = Broker('soc')
        ticket = broker.issue(NONCE)
        header = 'Bearer ' + broker.exchange(broker.issue(NONCE), NONCE)
        broker.close()
        broker.close()
        self.assertIsNone(broker.exchange(ticket, NONCE))
        self.assertIsNone(broker.subject(header))
        self.assertFalse(broker.revoke(header))
        with self.assertRaises(RuntimeError):
            broker.issue(NONCE)


class RestrictTests(unittest.TestCase):
    def test_intersects_each_grant_without_crossing_departments_or_networks(self):
        grants = (
            Grant('a', 'A', 'core', '10.10.0.0/16', 'SEC', frozenset({'read', 'approve'})),
            Grant('b', 'B', 'core', '10.10.10.128/25', 'DEV', frozenset({'history', 'request'})),
            Grant('c', 'C', 'core', '10.10.11.0/24', None, frozenset({'read'})),
            Grant('d', 'D', 'lab', '10.10.10.0/24', None, frozenset({'read'})),
            Grant('e', 'E', 'core', '10.10.10.0/24', None, frozenset({'approve'})),
        )
        actor = Principal('security', 'Security', (Group('a', 'A'),), grants, 42)
        result = pilot.restrict(actor)
        self.assertEqual(result, Principal('security', 'Security', actor.groups, (
            Grant('a', 'A', 'core', '10.10.10.0/24', 'SEC', frozenset({'read'})),
            Grant('b', 'B', 'core', '10.10.10.128/25', 'DEV', frozenset({'history'})),
        ), 42))
        self.assertTrue(result.allows('read', 'core', '10.10.10.0', 'SEC'))
        self.assertTrue(result.allows('history', 'core', '10.10.10.255', 'DEV'))
        self.assertFalse(result.allows('history', 'core', '10.10.10.127', 'DEV'))
        self.assertFalse(result.allows('read', 'core', '10.10.10.128', 'DEV'))
        self.assertFalse(result.allows('read', 'core', '10.10.11.0', 'SEC'))
        self.assertEqual(actor.grants, grants)
        self.assertEqual(pilot.restrict(result), result)

    def test_no_policy_cached_or_defaulted(self):
        grant = Grant('soc', 'SOC', 'core', '10.10.10.3/32', None, frozenset({'read'}))
        current = Principal('soc', 'SOC', (), (grant,), 1)
        self.assertEqual(pilot.restrict(current), current)
        revoked = Principal('soc', 'SOC', (), (), 2)
        self.assertEqual(pilot.restrict(revoked), revoked)
        self.assertFalse(pilot.restrict(revoked).allows('read', 'core', '10.10.10.3', None))

    def test_rejects_admin_and_nonpilot_subjects(self):
        for actor in (Principal('soc', 'SOC', (Group(ADMIN_GROUP, 'Admin'),), (), 1),
                      Principal('access', 'Admin', (), (), 1),
                      Principal('manager', 'Manager', (), (), 1),
                      Principal('SOC', 'SOC', (), (), 1), None):
            with self.assertRaises(ValueError):
                pilot.restrict(actor)
