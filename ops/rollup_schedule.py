"""Foreground scheduling for audited rollup publication."""
import json
import signal
import sys
from time import monotonic, sleep

import psycopg


def run(*, interval_seconds, acquire, publish, recheck=None):
    """Hold one session across ticks, with separate transactions for startup and each publication.

    The caller supplies the lock acquisition, audited publisher and optional
    diagnostic command builder. Return the terminal contention message only after
    closing the session and restoring the original signal handlers.
    """
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        for sig in previous:
            signal.signal(sig, stop)
        with psycopg.connect(autocommit=True, connect_timeout=5, application_name='ipatlas-rollup-scheduler') as db:
            db.execute("SET statement_timeout='5min'")
            with db.transaction():
                acquire(db)
            busy = 0
            last_success = None
            while not stopped:
                try:
                    with db.transaction():
                        result = publish(db)
                except psycopg.errors.LockNotAvailable:
                    busy += 1
                    message = 'PUBLISH_BUSY_LIMIT' if busy >= 3 else 'PUBLISH_BUSY'
                    if recheck is not None:
                        generation = last_success['generation'] if last_success else None
                        message = json.dumps({'operation': 'schedule', 'code': message, 'consecutive_busy': busy,
                                              'last_success': last_success, 'next_command': recheck(generation)},
                                             sort_keys=True)
                    if busy >= 3:
                        return message  # Report the terminal event only after releasing the session.
                    print(message, file=sys.stderr, flush=True)
                else:
                    busy = 0
                    last_success = {'generation': result['generation'], 'as_of': result['as_of']}
                    print(json.dumps(result, sort_keys=True), flush=True)
                # Fixed delay: no backlog of timer ticks and no transaction held during the wait.
                due = monotonic() + interval_seconds
                while not stopped and (remaining := due - monotonic()) > 0:
                    sleep(min(remaining, 0.2))
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
