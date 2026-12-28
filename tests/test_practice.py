"""The convenience profile must stay separate from ordinary demo and account policy."""
import os
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import patch
from urllib.request import ProxyHandler, build_opener

from tests.test_live_read import Client


class PracticeProfile(unittest.TestCase):
    def test_practice_cannot_be_combined_with_other_profiles(self):
        from api.live import create_app
        from api.signin import Origin
        from ops import local

        with patch.dict(os.environ, IPAM_DISPOSABLE='yes'):
            for config in [{'writes': False}, {'writes': True, 'accounts': Origin('https://portal.example')},
                           {'writes': True, 'pilot': 'soc'}, {'writes': True, 'shared_cursors': object()}]:
                with self.subTest(config=config), self.assertRaises(ValueError):
                    create_app(practice=True, **config)
        for option in (['--accounts'], ['--read-workers', '2']):
            with patch('sys.argv', ['local', 'demo', '--practice', *option]), patch.object(local, 'private_postgres') as pg:
                with redirect_stderr(StringIO()) as error, self.assertRaises(SystemExit):
                    local.main()
                pg.assert_not_called()
                self.assertIn('cannot', error.getvalue())


@unittest.skipUnless(os.getenv('IPATLAS_TEST_DOCKER') == 'yes', 'requires private Docker')
class PracticeHTTP(Client):
    def test_department_registration_requires_practice_and_admin(self):
        import psycopg

        from ops import mixed
        from ops.http_test import serve
        from tests.test_pools import sandbox

        with sandbox():
            with psycopg.connect() as db:
                mixed.populate(db)
            for practice in (False, True):
                with serve(writes=True, practice=practice) as self.url:
                    with build_opener(ProxyHandler({})).open(self.url + '/?practice=true', timeout=5) as response:
                        self.assertEqual(b'data-practice="true"' in response.read(), practice)
                    state = self.call('access', role='access')
                    self.assertNotIn('logins', state)
                    self.assertNotIn('pool_versions', state)
                    self.call('access', role='access', status=403, body={
                        'op': 'create_pool', 'vrf': 'lab', 'cidr': '10.10.64.0/20', 'name': '연습망',
                        'policy_version': 1, 'revision': state['revision'], 'ticket': 'QA', 'reason': '등록 확인'})
                    data = {'op': 'create_department', 'code': 'OPS2', 'name': '시험 운영팀',
                            'revision': state['revision'], 'reason': '등록 확인'}
                    self.call('access', role='manager', body=data, status=403)
                    self.call('access', role='access', body={'op': 'create_vrf', 'vrf': 'north',
                              'revision': state['revision'], 'reason': '등록 확인'}, status=403)
                    self.call('access', role='access', body={'op': 'expand_vrf', 'vrf': 'lab', 'scope': '10.0.0.0/8',
                              'revision': state['revision'], 'policy_version': 1, 'reason': '확장 확인'}, status=403)
                    result = self.call('access', role='access', body=data, status=200 if practice else 403)
                    if practice:
                        self.assertIn({'code': 'OPS2', 'name': '시험 운영팀'}, result['departments'])
                        self.assertEqual(result['audit'][0]['target'], 'OPS2')
                        self.call('access', role='access', body=data, status=409)
                        self.call('access', role='access', body={**data, 'revision': result['revision'],
                                  'code': 'OPS3', 'reason': ''}, status=422)
