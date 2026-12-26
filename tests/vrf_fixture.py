"""Shared fixtures for disposable tests also documented against 003–024."""


def insert_vrf(db, name, scope):
    # The early ledger tests can run before the management catalog exists.
    # Both psycopg connections and cursors (including dict_row) are used here.
    present = db.execute("""SELECT 1 FROM pg_attribute WHERE attrelid='ipam.vrf'::regclass
                            AND attname='management_cidr' AND NOT attisdropped""").fetchone()
    if present is None:
        db.execute('INSERT INTO ipam.vrf(vrf) VALUES (%s)', (name,))
    else:
        db.execute('INSERT INTO ipam.vrf(vrf,management_cidr) VALUES (%s,%s)', (name, scope))
