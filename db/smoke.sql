-- Run on a disposable test database. Identity sequence values advance even on rollback.
BEGIN;
SET LOCAL TIME ZONE 'UTC';
INSERT INTO ipam.vrf VALUES ('smoke-a'), ('smoke-b');
INSERT INTO ipam.department VALUES
    ('N', 'Network'), ('I', 'IDC'), ('S', 'Security');
INSERT INTO ipam.prefix (vrf, network, department_code, valid_from, valid_to) VALUES
    ('smoke-a', '10.0.0.0/8',   'N', now() - interval '4 days', NULL),
    ('smoke-a', '10.1.2.0/24',  'N', now() - interval '3 days', now() - interval '1 day'),
    ('smoke-a', '10.1.2.0/24',  'I', now() - interval '1 day', NULL),
    ('smoke-b', '10.0.0.0/8',   'S', now() - interval '4 days', NULL);
INSERT INTO ipam.address (vrf, ip) VALUES
    ('smoke-a', '10.1.2.1'), ('smoke-a', '10.1.2.2'),
    ('smoke-a', '10.1.3.1'), ('smoke-b', '10.1.2.1');

DO $test$
DECLARE
    example bigint;
    boundary_time timestamptz := now() - interval '1 day';
BEGIN
    SELECT id INTO STRICT example FROM ipam.address
     WHERE vrf='smoke-a' AND ip='10.1.2.1';

    INSERT INTO ipam.allocation (address_id, state, department_code, valid_from, valid_to) VALUES
        (example, 'RESERVED', NULL, boundary_time - interval '1 day', boundary_time),
        (example, 'ASSIGNED', 'S', boundary_time, NULL);

    IF NOT EXISTS (SELECT FROM ipam.allocation
        WHERE address_id = example AND state = 'ASSIGNED'
          AND tstzrange(valid_from,valid_to,'[)') @> boundary_time)
       OR EXISTS (SELECT FROM ipam.allocation
        WHERE address_id = example AND state = 'RESERVED'
          AND tstzrange(valid_from,valid_to,'[)') @> boundary_time)
    THEN RAISE EXCEPTION 'incorrect interval boundary'; END IF;

    BEGIN
        INSERT INTO ipam.address (vrf, ip) VALUES ('smoke-a', '10.1.2.1');
        RAISE EXCEPTION 'duplicate address accepted';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    BEGIN
        INSERT INTO ipam.address (vrf, ip) VALUES ('smoke-a', '10.1.2.0/24');
        RAISE EXCEPTION 'non-host mask accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO ipam.address (vrf, ip) VALUES ('smoke-a', '2001:db8::1');
        RAISE EXCEPTION 'IPv6 accepted in v4 inventory';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        INSERT INTO ipam.prefix (vrf, network, department_code, valid_from)
            VALUES ('smoke-a', '10.1.2.0/24', 'S', now());
        RAISE EXCEPTION 'overlapping ownership accepted';
    EXCEPTION WHEN exclusion_violation THEN NULL; END;
    BEGIN
        INSERT INTO ipam.allocation (address_id, state, valid_from)
            VALUES (example, 'BLOCKED', now());
        RAISE EXCEPTION 'overlapping allocation accepted';
    EXCEPTION WHEN exclusion_violation THEN NULL; END;
    BEGIN
        INSERT INTO ipam.allocation (address_id, state, valid_from, valid_to)
            VALUES (example, 'RESERVED', now(), now());
        RAISE EXCEPTION 'empty interval accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;

    INSERT INTO ipam.last_observation VALUES (example, 'flow', boundary_time);
    INSERT INTO ipam.last_observation VALUES (example, 'flow', boundary_time - interval '1 minute')
        ON CONFLICT (address_id, source) DO UPDATE SET seen_at = EXCLUDED.seen_at
        WHERE EXCLUDED.seen_at > ipam.last_observation.seen_at;
    IF NOT EXISTS (SELECT FROM ipam.current_address WHERE id=example
                     AND allocation='ASSIGNED' AND department_code='S'
                     AND prefix_code='I' AND last_seen_at=boundary_time)
    THEN RAISE EXCEPTION 'override or late observation failed'; END IF;
    IF NOT EXISTS (SELECT FROM ipam.current_address WHERE vrf='smoke-a' AND ip='10.1.2.2'
                     AND department_code='I' AND allocation='FREE')
       OR NOT EXISTS (SELECT FROM ipam.current_address WHERE vrf='smoke-b'
                     AND ip='10.1.2.1' AND department_code='S' AND allocation='FREE')
       OR NOT EXISTS (SELECT FROM ipam.current_address WHERE vrf='smoke-a'
                     AND ip='10.1.3.1' AND department_code='N')
    THEN RAISE EXCEPTION 'prefix inheritance or VRF isolation failed'; END IF;
    IF (SELECT count(*) FROM ipam.current_address WHERE vrf='smoke-a'
        AND ip BETWEEN host(network('10.1.2.0/24'::inet))::inet
                   AND host(broadcast('10.1.2.0/24'::inet))::inet) <> 2
    THEN RAISE EXCEPTION 'range lookup failed'; END IF;
END
$test$;
ROLLBACK;
