"""Real portal → approval → persisted audit, followed by a rollup reconciliation."""
import os
import subprocess
import sys
from urllib.parse import urlsplit

import psycopg

from ops.http_test import serve


def main():
    if os.getenv('IPAM_DISPOSABLE') != 'yes':
        raise SystemExit('Requires an isolated synthetic v2 database')
    with serve(writes=True) as base:
        with psycopg.connect() as db:
            ip, = db.execute("""SELECT host(ip) FROM ipam.inventory_at('core', '10.10.10.0/24', now())
                                WHERE history_complete AND allocation='FREE' AND activity='QUIET'
                                  AND NOT future_reserved AND address_version=0 ORDER BY ip LIMIT 1""").fetchone()
        subprocess.run([sys.executable, 'tests/portal_browser.py', '--base-url', base,
                        '--preview-delegation', '--write-ip', ip], check=True, timeout=120)
        with psycopg.connect() as db:
            audit_id, = db.execute("""SELECT a.id FROM ipam.audit a JOIN ipam.address s ON s.id=a.address_id
                JOIN ipam.change_request r ON r.audit_id=a.id JOIN ipam.outbox o ON o.audit_id=a.id
                WHERE s.vrf='core' AND s.ip=%s AND r.requester='manager' AND r.approver='approver'
                  AND a.after_data->>'ticket'='IPAM-2412' AND o.published_at IS NULL""", (ip,)).fetchone()
        subprocess.run([sys.executable, '-m', 'projections.worker'], check=True, timeout=30)
        with psycopg.connect() as db:
            assert db.execute('SELECT published_at IS NOT NULL FROM ipam.outbox WHERE audit_id=%s',
                              (audit_id,)).fetchone() == (True,)
            assert db.execute("""SELECT sum(count) FROM ipam.rollup WHERE vrf='core'
                              AND using_department_code='DEV' AND allocation='ASSIGNED'""").fetchone()[0] >= 2
        subprocess.run([sys.executable, '-m', 'benchmark.read_load', '--port', str(urlsplit(base).port),
                        '--users', '3', '--warmup-batches', '1', '--batches', '2'], check=True, timeout=90)


if __name__ == '__main__':
    main()
