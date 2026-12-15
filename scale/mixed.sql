-- Supplemental sparse state; run once, only in the scale/inventory.sql fixture.
\set ON_ERROR_STOP on
\timing on
BEGIN;
DO $$ BEGIN
  IF (SELECT count(*) FROM ipam.address) <> 20000000 OR
     (SELECT count(*) FROM ipam.prefix) <> 4 OR
     EXISTS (SELECT FROM ipam.allocation) OR EXISTS (SELECT FROM ipam.last_observation) THEN
    RAISE EXCEPTION 'Requires the unchanged scale/inventory.sql test dataset';
  END IF;
END $$;
INSERT INTO ipam.department VALUES ('NET','Network'),('SEC','Security');
INSERT INTO ipam.prefix(vrf,network,department_code,valid_from)
SELECT vrf, set_masklen(inet '10.0.0.0' + n,24)::cidr, 'NET', '2020-01-01Z'
FROM ipam.vrf CROSS JOIN generate_series(0,4999999,256) AS g(n);
INSERT INTO ipam.allocation(address_id, state, department_code, valid_from)
SELECT id, CASE (ip - inet '10.0.0.0') % 1000 WHEN 0 THEN 'BLOCKED' WHEN 100 THEN 'RESERVED' ELSE 'ASSIGNED' END,
'SEC', '2020-01-01Z' FROM ipam.address WHERE (ip - inet '10.0.0.0') % 100 = 0;
INSERT INTO ipam.last_observation(address_id, source, seen_at)
SELECT id, 'flow', now() FROM ipam.address WHERE (ip - inet '10.0.0.0') % 50 = 0;
COMMIT;
ANALYZE ipam.allocation;
ANALYZE ipam.last_observation;
ANALYZE ipam.prefix;
SELECT state,count(*) FROM ipam.allocation GROUP BY state;
SELECT count(*) FROM ipam.last_observation;
EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM ipam.current_address WHERE vrf='b001' AND ip BETWEEN '10.1.1.0' AND '10.1.1.255' ORDER BY ip;
