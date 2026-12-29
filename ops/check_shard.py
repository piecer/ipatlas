"""Run one partition of ordinary unittest discovery under ops.local check."""
import argparse
import os
import unittest

# Move only measured, self-contained modules. New tests default to core.
# In particular, never split the shared Intake database across test methods.
MODULES = {
    'tests.test_observation_ops': 'observations',
    'tests.test_evidence_upgrade': 'publication',
    'tests.test_publication_cycle': 'publication',
    'tests.test_rollup_schedule': 'publication',
    'tests.test_rollup_verification': 'publication',
}
SHARDS = ('core', 'observations', 'publication')


def _cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _cases(item)
        else:
            yield item


def discover():
    loader = unittest.TestLoader()
    suite = loader.discover('.')
    if loader.errors:
        raise RuntimeError('\n'.join(map(str, loader.errors)))
    parts = {name: unittest.TestSuite() for name in SHARDS}
    seen = set()
    for case in _cases(suite):
        module = type(case).__module__
        seen.add(module)
        parts[MODULES.get(module, 'core')].addTest(case)
    missing = MODULES.keys() - seen
    if missing or not all(part.countTestCases() for part in parts.values()):
        raise RuntimeError(f'Incomplete discovery; empty shard or missing test modules: {sorted(missing)}')
    return parts


def main():
    from ops.recovery import _private_container

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('shard', choices=SHARDS)
    name = parser.parse_args().shard
    if not __debug__ or any(os.getenv(flag) != 'yes' for flag in ('IPATLAS_TEST_DOCKER', 'IPATLAS_LIVE_TEST')):
        parser.error('use python -m ops.local check --shard NAME')
    _private_container(os.environ)
    parts = discover()
    print('Discovered:', {key: part.countTestCases() for key, part in parts.items()}, 'running:', name, flush=True)
    result = unittest.TextTestRunner(verbosity=2).run(parts[name])
    if not result.wasSuccessful():
        return 1
    # Only core includes opt-ins exercised later in the scenario job.
    if name != 'core' and result.skipped:
        raise RuntimeError(f'Unexpected skipped tests in {name}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
