"""Admission checks also run without the optional server dependencies."""
from datetime import UTC, datetime
from unittest import TestCase


class Inputs(TestCase):
    def test_bounded_single_target(self):
        from api.inputs import AddressQuery, Problem
        base = {'vrf': 'core', 'cidr': '10.10.0.0/16'}
        self.assertEqual(500, AddressQuery.parse(base).limit)
        self.assertEqual('10.10.10.2/32', str(AddressQuery.parse(
            {'vrf': 'core', 'ip': '10.10.10.2'}).network))
        for cidr in ('0.0.0.0/0', '10.0.0.0/8', '255.255.255.255/32'):
            with self.subTest(cidr=cidr):
                query = AddressQuery.parse({**base, 'cidr': cidr})
                self.assertEqual((cidr, False, 500), (str(query.network), query.single, query.limit))
        for args in ({'limit': '501'}, {'limit': '0'}, {'limit': '2.0'}, {'cidr': '10.10.1.1/24'},
                     {'cidr': '10.10.0.0/8'}, {'cidr': '10.0.0.0/08'}, {'cidr': '0.0.0.0/0', 'limit': '501'},
                     {'cidr': '::/32'}, {'ip': '10.10.10.2'},
                     {'allocation': 'other'}, {'activity': 'USED'}, {'department': 'forged'},
                     {'as_of': '2020-01-01'}, {'as_of': '2024-04-31T01:02:03Z'}, {'vrf': ' '},
                     {'cidr': '10.10.10.2'}, {'department_code': 'a\x00b'}):
            with self.subTest(args=args):
                with self.assertRaises(Problem) as exc:
                    AddressQuery.parse({**base, **args})
                self.assertEqual(422, exc.exception.status)

    def test_cursors_are_bounded_expiring_subject_filter_and_snapshot_bound(self):
        from api.inputs import AddressQuery, Cursors, Problem
        args = {'vrf': 'core', 'cidr': '10.10.0.0/16', 'limit': '2'}
        query = AddressQuery.parse(args)
        stamp = datetime.now(UTC)
        now = [0]
        cursors = Cursors(size=1, ttl=10, clock=lambda: now[0])
        token = cursors.issue('scope', query, 'rev', stamp, '10.10.10.2')
        self.assertNotIn('10.10.10.2', token)
        self.assertEqual((stamp, '10.10.10.2'), cursors.resume(token, 'scope', query, 'rev'))
        for scope, params, rev in [('other', query, 'rev'), ('scope', query, 'changed'),
                                   ('scope', AddressQuery.parse({**args, 'activity': 'QUIET'}), 'rev')]:
            with self.assertRaises(Problem) as exc:
                cursors.resume(token, scope, params, rev)
            self.assertEqual((409, 'CURSOR_STALE'), (exc.exception.status, exc.exception.code))
        new = cursors.issue('scope', query, 'rev', stamp, '10.10.10.4')
        with self.assertRaises(Problem):
            cursors.resume(token, 'scope', query, 'rev')
        now[0] = 10
        with self.assertRaises(Problem):
            cursors.resume(new, 'scope', query, 'rev')
