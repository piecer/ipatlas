-- Executed in one transaction by load.psql in a dedicated, empty test database.
DO $$
BEGIN
    IF EXISTS (SELECT FROM ipam.vrf) OR EXISTS (SELECT FROM ipam.department) THEN
        RAISE EXCEPTION 'Benchmark requires a fresh empty database';
    END IF;
END $$;

INSERT INTO ipam.vrf(vrf)
SELECT DISTINCT vrf FROM ipam_fixture;

INSERT INTO ipam.department(code, name)
SELECT DISTINCT department_code, 'Fixture ' || department_code
FROM ipam_fixture WHERE department_code IS NOT NULL;

INSERT INTO ipam.address(vrf, ip)
SELECT vrf, ip FROM ipam_fixture;

INSERT INTO ipam.allocation(address_id, state, department_code, valid_from)
SELECT a.id, f.allocation, f.department_code, TIMESTAMPTZ '2020-01-01 00:00:00+00'
FROM ipam_fixture f
JOIN ipam.address a ON (a.vrf, a.ip) = (f.vrf, f.ip)
WHERE f.allocation <> 'FREE';

SELECT allocation, count(*) AS input_rows
FROM ipam_fixture GROUP BY allocation ORDER BY allocation;
