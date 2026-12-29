"""Stop a size measurement if a smaller response loses or substitutes data."""
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch


class AccessReads(unittest.TestCase):
    def test_incomplete_run_does_not_publish_a_partial_measurement(self):
        from benchmark import access_reads

        output = StringIO()
        with (patch.object(access_reads, 'measure', side_effect=[{'partial': 1}, ValueError('private detail')]),
              redirect_stdout(output)):
            self.assertEqual(1, access_reads.main([]))
        self.assertNotIn('partial', output.getvalue())
        self.assertNotIn('private detail', output.getvalue())
        self.assertIn('"complete": false', output.getvalue())

    def test_no_external_target(self):
        from benchmark import access_reads

        with (patch.object(access_reads, 'measure') as measure, patch('sys.stderr', StringIO()),
              self.assertRaises(SystemExit) as error):
            access_reads.main(['--url', 'https://example.invalid'])
        self.assertEqual(2, error.exception.code)
        measure.assert_not_called()

    def test_history_checks_every_revision_and_uses_exclusive_cursors(self):
        from benchmark.access_reads import check_page

        for first, count, cursor in [(43, 20, 24), (23, 20, 4), (3, 1, None)]:
            rows = [{'revision': n} for n in range(first, first - count, -1)]
            page = {'revision': 43, 'items': rows, 'next_before': cursor}
            with self.subTest(first=first):
                self.assertEqual(cursor, check_page(page, 43, list(range(first, 2, -1))))
                for bad in [{'revision': 44}, {'items': rows[:-1]}, {'items': rows + rows[-1:]},
                            {'items': [{'revision': first - 1}, *rows[1:]]},
                            {'next_before': None if cursor else 3}, {'next_before': True}, {'next_before': first}]:
                    with self.subTest(bad=bad), self.assertRaises(ValueError):
                        check_page(page | bad, 43, list(range(first, 2, -1)))

    def test_exactly_twenty_rows_do_not_require_an_empty_page(self):
        from benchmark.access_reads import check_page

        expected = list(range(22, 2, -1))
        page = {'revision': 22, 'items': [{'revision': n} for n in expected], 'next_before': None}
        self.assertIsNone(check_page(page, 22, expected))
        with self.assertRaises(ValueError):
            check_page(page | {'next_before': 3}, 22, expected)

    def test_role_split_does_not_expose_a_vrf_with_no_rule(self):
        from benchmark.access_reads import check_session

        scopes = {'v001': '10.0.0.0/8', 'v002': '192.0.2.7/32'}
        grants = [{'group_id': 'g001', 'actions': ['read', 'request'], 'department_code': None,
                   'vrf': v, 'cidr': cidr} for v, cidr in scopes.items()]
        data = {'vrfs': list(scopes), 'pool_vrfs': list(scopes), 'grants': grants, 'vrf_scopes': scopes,
                'actions': ['read', 'request'], 'subject': 'u001'}
        check_session(data, scopes)
        for bad in [{'pool_vrfs': [*scopes, 'v003']}, {'grants': grants[:1] * 2}, {'vrfs': ['v001']},
                    {'grants': [grants[0] | {'department_code': 'D001'}, grants[1]]},
                    {'actions': ['approve', 'read', 'request']}, {'vrf_scopes': scopes | {'v002': '0.0.0.0/0'}}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check_session(data | bad, scopes)
