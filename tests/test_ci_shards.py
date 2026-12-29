"""Exercise the CI split without starting databases or running nested suites."""
import io
import sys
import unittest
from contextlib import redirect_stderr
from importlib.util import find_spec
from unittest.mock import patch

from ops import local

SHARDS = ('core', 'observations', 'publication')


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item.id()


class CheckShards(unittest.TestCase):
    def test_cli_selects_exactly_one_shard_with_the_full_test_profile(self):
        config = {'PGDATABASE': 'fixture'}
        for name in SHARDS:
            with (self.subTest(shard=name), patch.object(sys, 'argv', ['ops.local', 'check', '--shard', name]),
                  patch.object(local, 'private_postgres') as pg, patch.object(local, 'run') as run,
                  patch.object(local.signal, 'signal')):
                pg.return_value.__enter__.return_value = config
                local.main()
                commands = [c.args for c in run.call_args_list]
                self.assertEqual(commands[-1], ({**config, 'IPATLAS_TEST_DOCKER': 'yes', 'IPATLAS_LIVE_TEST': 'yes'},
                                                sys.executable, '-m', 'ops.check_shard', name))
                self.assertEqual(sum('contracts.check_v2' in c for c in commands), int(name == 'core'))
                self.assertEqual(sum('scale/check_map.py' in c for c in commands), int(name == 'core'))
                self.assertFalse(any('discover' in c for c in commands))

    def test_unsharded_local_check_and_browser_options(self):
        with patch.object(local, 'run') as run:
            local.check({}, browser=False)
            self.assertEqual(run.call_args.args[1:], (sys.executable, '-m', 'unittest', 'discover', '-v'))
        for args in (['--shard', 'unknown'], ['--shard', 'core', '--browser'],
                     ['--only-browser', '--shard', 'observations']):
            with (self.subTest(args=args), patch.object(sys, 'argv', ['ops.local', 'check', *args]),
                  patch.object(local, 'private_postgres') as pg, redirect_stderr(io.StringIO()),
                  self.assertRaises(SystemExit) as refused):
                local.main()
            self.assertEqual(refused.exception.code, 2)
            pg.assert_not_called()

    @unittest.skipUnless(find_spec('yaml') and find_spec('jsonschema'), 'requires contract dependencies')
    def test_ci_jobs_cover_real_discovery_once_without_splitting_module_fixtures(self):
        import yaml

        from ops import check_shard

        jobs = yaml.safe_load((local.ROOT / '.github/workflows/test.yml').read_text())['jobs']
        self.assertCountEqual(jobs['integration']['needs'], [*SHARDS, 'browser', 'scenarios'])
        self.assertEqual(jobs['integration']['if'], 'always()')
        original = list(cases(unittest.TestLoader().discover(str(local.ROOT))))
        self.assertTrue(any(t.startswith('benchmark.') for t in original))
        parts = check_shard.discover()
        self.assertCountEqual(parts, SHARDS)
        union = []
        owners = {}
        for name in SHARDS:
            steps = [step['run'] for step in jobs[name]['steps'] if 'run' in step]
            self.assertIn(f'python -m ops.local check --shard {name}', steps)
            selected = list(cases(parts[name]))
            self.assertTrue(selected)
            for key in selected:
                module = key.rsplit('.', 2)[0]
                self.assertEqual(owners.setdefault(module, name), name)
            union.extend(selected)
        self.assertCountEqual(union, original)
        self.assertEqual(owners[__name__], 'core')  # New modules are not an opt-in list.
        self.assertEqual(owners['tests.test_observation_ops'], 'observations')
        self.assertEqual(owners['tests.test_rollup_schedule'], 'publication')
        for name in SHARDS:
            self.assertEqual(list(cases(parts[name])), [k for k in original if owners[k.rsplit('.', 2)[0]] == name])

    def test_empty_or_incomplete_discovery_fails_closed(self):
        from ops import check_shard

        with patch.object(unittest.TestLoader, 'discover', return_value=unittest.TestSuite()), self.assertRaises(RuntimeError):
            check_shard.discover()
        with patch.object(unittest.TestLoader, 'discover', return_value=unittest.TestSuite([self])), self.assertRaises(RuntimeError):
            check_shard.discover()
