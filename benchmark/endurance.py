"""Bounded loopback mixed reads, with an optional concurrent synthetic writer."""

import asyncio
from collections import Counter
from inspect import iscoroutinefunction
from itertools import product
from math import ceil

from benchmark import read_load

USERS = (1, 10, 50)
MULTIPLIERS = (0, 1, 2)
REQUEST_TIMEOUT = 5
SMOKE_BUDGET = 60
MAX_BATCHES = 500_000
WARMUP_SECONDS = 300
MEASURE_SECONDS = 900
DRAIN_SECONDS = 10
P95_MS = dict(single=100, map=200, block=500, total=1000, department=1000)


class _Stats:
    """Nearest ranks over all successes, rounded UP to 0.1 ms, never sampled."""

    def __init__(self):
        self.bins = Counter()
        self.failures = Counter()

    def observe(self, seconds, error):
        if error:
            self.failures[error] += 1
        else:
            # Successful requests are strictly bounded by REQUEST_TIMEOUT.
            self.bins[ceil(seconds * 10000)] += 1

    def report(self, elapsed):
        count = self.bins.total()
        errors = self.failures.total()
        attempts = count + errors
        stats = dict(attempts=attempts, successes=count, errors=errors,
                     error_types=dict(self.failures), success_rps=count / elapsed,
                     error_rate=errors / attempts if attempts else None)
        ordered = sorted(self.bins.items())
        for p in (50, 95, 99):
            rank = ceil(count * p / 100)
            stats[f'p{p}_ms'] = None
            for bucket, number in ordered:
                rank -= number
                if rank <= 0:
                    stats[f'p{p}_ms'] = bucket / 10
                    break
        return stats


async def _read(port, kind, stats, end, dense_size):
    clock = asyncio.get_running_loop().time
    before = clock()
    deadline = min(end, before + REQUEST_TIMEOUT)
    try:
        async with asyncio.timeout_at(deadline):
            if dense_size is None:
                error = await read_load.request(port, kind)
            else:
                error = await read_load.request(port, kind, dense_size=dense_size)
    except TimeoutError:
        error = 'timeout'
    except (OSError, asyncio.IncompleteReadError):
        error = 'transport'
    except (ValueError, IndexError, RecursionError, asyncio.LimitOverrunError):
        error = 'invalid_response'
    after = clock()
    stats.observe(after - before, 'timeout' if after >= deadline else error)


async def _phase(port, users, rate, update, *, batches=0, seconds=0, dense_size=None):
    clock = asyncio.get_running_loop().time
    stats = {kind: _Stats() for kind in read_load.READS}
    cap = MAX_BATCHES if seconds else 1000
    work = read_load.schedule(cap)
    first_response = asyncio.Event()
    finished = asyncio.Event()
    writing = bool(rate)
    submitted = committed = active = 0
    failure = None
    start = clock()
    budget = seconds + DRAIN_SECONDS if seconds else SMOKE_BUDGET
    end = start + budget

    async def reader():
        nonlocal submitted, active
        while not failure and clock() < end:
            # Admit whole shuffled batches. Keep reads live during the first commit
            # even if the loopback fixture can serve 200 reads faster than a write.
            if submitted % len(read_load.BATCH) == 0:
                if seconds:
                    if clock() >= start + seconds:
                        break
                elif submitted >= batches * len(read_load.BATCH) and not writing:
                    break
            kind = next(work, None)
            if kind is None:
                break
            submitted += 1
            active += 1
            await _read(port, kind, stats[kind], end, dense_size)
            active -= 1
            first_response.set()

    async def writer():
        nonlocal writing, committed, failure
        # One bounded commit batch per monotonic second. Neither catch-up
        # bursts nor commits after the readers stop can satisfy a missed tick.
        for tick in range(seconds or SMOKE_BUDGET):
            due = start + tick
            while clock() < due and not finished.is_set():
                try:
                    async with asyncio.timeout_at(due):
                        await finished.wait()
                except TimeoutError:
                    pass
            if finished.is_set():
                return
            writing = True
            try:
                async with asyncio.timeout_at(due + 1):
                    # Opening connections does not prove the server has received
                    # a measured GET. Bracket commits with measured responses.
                    if not tick:
                        await first_response.wait()
                    if clock() >= due + 1:
                        raise TimeoutError
                    if not active:
                        failure = 'no_overlap'
                        return
                    n = await asyncio.to_thread(update, rate)
                if type(n) is int and 0 <= n <= rate:
                    committed += n
                if clock() >= due + 1:
                    raise TimeoutError
                if not active:
                    failure = 'no_overlap'
                    return
                if type(n) is not int or n != rate:
                    failure = 'wrong_count'
                    return
            except TimeoutError:
                failure = 'timeout'
                return
            except Exception:
                failure = 'update_error'
                return
            finally:
                writing = False

    async with asyncio.TaskGroup() as tasks:
        readers = [tasks.create_task(reader()) for _ in range(users)]
        if rate:
            tasks.create_task(writer())
        await asyncio.gather(*readers)
        elapsed = clock() - start
        finished.set()

    endpoints = {k: s.report(elapsed) for k, s in stats.items()}
    errors = sum(s['errors'] for s in endpoints.values())
    planned = (seconds or ceil(elapsed)) * rate
    # Drain time belongs to read latency/RPS, not the fixed-rate write window.
    window = min(elapsed, seconds) if seconds else elapsed
    updates = dict(target_per_second=rate, planned=planned, committed=committed,
                   window_seconds=window, committed_per_second=committed / window,
                   failure=failure,
                   complete=not failure and committed == planned)
    complete = (seconds <= elapsed < budget and 0 < submitted < cap * len(read_load.BATCH)
                and submitted >= batches * len(read_load.BATCH)
                and submitted % len(read_load.BATCH) == 0 and updates['complete'])
    return dict(attempts=submitted, errors=errors, elapsed_seconds=elapsed,
                success_rps=(submitted - errors) / elapsed,
                error_rate=errors / submitted if submitted else None,
                complete=complete, updates=updates, endpoints=endpoints)


def _cells(release):
    return product(USERS, MULTIPLIERS, (1, 2, 3) if release else (1,))


def _qualifies(phase, seconds, rate, *, measured):
    """Check a single phase; never pool samples or average away a bad run."""
    elapsed = phase['elapsed_seconds']
    updates = phase['updates']
    if not (seconds <= elapsed < seconds + DRAIN_SECONDS
            and updates['target_per_second'] == updates['committed_per_second'] == rate
            and updates['window_seconds'] == seconds and updates['failure'] is None
            and updates['planned'] == updates['committed'] == rate * seconds):
        return False
    attempts = phase['attempts']
    if not (type(attempts) is int and 0 < attempts < MAX_BATCHES * len(read_load.BATCH)
            and attempts % len(read_load.BATCH) == 0 and phase['errors'] == phase['error_rate'] == 0
            and phase['success_rps'] == attempts / elapsed):
        return False
    for kind, (weight, _) in read_load.READS.items():
        stats = phase['endpoints'][kind]
        count = attempts // len(read_load.BATCH) * weight
        if not (stats['successes'] == stats['attempts'] == count
                and stats['errors'] == stats['error_rate'] == 0 and stats['error_types'] == {}
                and stats['success_rps'] == count / elapsed):
            return False
        if measured:
            ranks = (stats['p50_ms'], stats['p95_ms'], stats['p99_ms'])
            if not (count >= 1000 and all(type(p) in (int, float) for p in ranks)
                    and 0 < ranks[0] <= ranks[1] <= ranks[2] <= REQUEST_TIMEOUT * 1000
                    and ranks[1] <= P95_MS[kind]):
                return False
    return True


def summarize(cases, *, peak, release=False):
    """Distinguish a structurally complete matrix from release-quality evidence."""
    expected = set(_cells(release))
    errors = 0
    complete = passed = False
    try:
        actual = {(c['users'], c['multiplier'], c['iteration']) for c in cases}
        phases = [p for c in cases for p in (c['warmup'], c)]
        errors = sum(p['errors'] + int(p['updates']['complete'] is not True) for p in phases)
        complete = (len(cases) == len(expected) and actual == expected
                    and all(type(n) is int for cell in actual for n in cell)
                    and all(p['complete'] is True and p['updates']['complete'] is True
                            and p['endpoints'].keys() == read_load.READS.keys() for p in phases))
        passed = (release is True and complete and not errors
                  and type(peak) is int and 1 <= peak <= 100
                  and all(_qualifies(c['warmup'], WARMUP_SECONDS, peak * c['multiplier'],
                                     measured=False)
                          and _qualifies(c, MEASURE_SECONDS, peak * c['multiplier'], measured=True)
                          for c in cases))
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        # Missing or malformed measurements are not evidence of a pass.
        passed = False
    return dict(complete=complete, errors=errors, passed=passed, cases=cases,
                peak=peak, release=release, seed=read_load.SEED, p95_targets_ms=P95_MS.copy(),
                request_timeout_seconds=REQUEST_TIMEOUT, latency_bucket_ms=0.1)


async def run_matrix(port, *, peak, update, release=False, dense_size=None):
    """Run counted smoke by default; only the full timed matrix can pass.

    Each write tick calls update(peak * multiplier) once. It must return the
    number committed within that second and bound its own I/O: a timed-out
    thread cannot be killed. Smoke warm-ups are read-only and excluded.
    """
    if (type(port) is not int or not 1 <= port <= 65535 or type(peak) is not int
            or not 1 <= peak <= 100 or type(release) is not bool
            or (release and dense_size != 5_000_000)
            or not callable(update) or iscoroutinefunction(update)):
        raise ValueError('invalid matrix options')
    warm_plan = dict(seconds=WARMUP_SECONDS) if release else dict(batches=2)
    measure_plan = dict(seconds=MEASURE_SECONDS) if release else dict(batches=10)
    if dense_size is not None:
        if type(dense_size) is not int or not 4096 <= dense_size <= 5000000:
            raise ValueError('invalid dense profile')
        warm_plan['dense_size'] = dense_size
        # Require multiple paced write ticks also at high concurrency. Unlike
        # the full release run this timed smoke never qualifies for rollout.
        measure_plan = dict(seconds=MEASURE_SECONDS if release else 4, dense_size=dense_size)
    cases = []
    for users, multiplier, iteration in _cells(release):
        rate = peak * multiplier
        warmup = await _phase(port, users, rate if release else 0, update, **warm_plan)
        if warmup['updates']['failure'] == 'timeout':
            # A cancelled to_thread await does not stop synchronous I/O. Never
            # start another phase when a preceding write might still commit.
            result = summarize(cases, peak=peak, release=release)
            result['errors'] += warmup['errors'] + 1
            result['aborted_warmup'] = warmup
            return result
        case = await _phase(port, users, rate, update, **measure_plan)
        case.update(users=users, multiplier=multiplier, iteration=iteration, warmup=warmup)
        cases.append(case)
        if case['updates']['failure'] == 'timeout':
            break
    return summarize(cases, peak=peak, release=release)
