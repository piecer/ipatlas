-- Dedicated empty fixture DB only, after db/001_init.sql. 4 x 5M = 20M addresses.
\set ON_ERROR_STOP on
\timing on
BEGIN;
DO $$ BEGIN
  IF EXISTS (SELECT FROM ipam.vrf) OR EXISTS (SELECT FROM ipam.department) THEN
    RAISE EXCEPTION 'Requires empty test database';
  END IF;
END $$;
INSERT INTO ipam.department VALUES ('OPS','Operations');
INSERT INTO ipam.vrf VALUES ('b000'),('b001'),('b002'),('b003');
INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
SELECT vrf,'10.0.0.0/8','OPS','2020-01-01Z' FROM ipam.vrf;
INSERT INTO ipam.address(vrf,ip)
SELECT v.vrf, inet '10.0.0.0' + g.n
FROM ipam.vrf v CROSS JOIN generate_series(0,4999999) AS g(n);
COMMIT;
VACUUM (ANALYZE) ipam.address;
ANALYZE ipam.prefix;
SELECT vrf,min(ip),max(ip),count(*) FROM ipam.address GROUP BY vrf ORDER BY vrf;
SELECT pg_table_size('ipam.address') AS table_bytes, pg_indexes_size('ipam.address') AS index_bytes;
EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM ipam.current_address WHERE vrf='b001' AND ip BETWEEN '10.1.1.0' AND '10.1.1.255' ORDER BY ip;
