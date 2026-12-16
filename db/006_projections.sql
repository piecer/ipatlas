-- Apply after 005_read.sql. Only the committed generation is visible to readers.
BEGIN;
CREATE TABLE ipam.rollup_head (
    generation bigint PRIMARY KEY CHECK (generation > 0),
    as_of timestamptz NOT NULL CHECK (isfinite(as_of))
);
CREATE UNIQUE INDEX rollup_singleton ON ipam.rollup_head ((true));

CREATE TABLE ipam.rollup (
    generation bigint NOT NULL REFERENCES ipam.rollup_head ON DELETE CASCADE,
    vrf text NOT NULL,
    block cidr NOT NULL CHECK (family(block) = 4 AND masklen(block) = 24),
    managing_department_code text,
    using_department_code text,
    department_code text,
    allocation text NOT NULL CHECK (allocation IN ('FREE','ASSIGNED','RESERVED','BLOCKED')),
    activity text NOT NULL CHECK (activity IN ('SEEN','QUIET','UNKNOWN')),
    count bigint NOT NULL CHECK (count BETWEEN 1 AND 256),
    -- A bit per last octet lets partial grants use this exact generation, even
    -- if an ownership correction was recorded after publication.
    members bit(256) NOT NULL CHECK (bit_count(members) = count),
    UNIQUE NULLS NOT DISTINCT (generation, vrf, block, managing_department_code,
                               using_department_code, department_code, allocation, activity)
);

CREATE FUNCTION ipam.refresh_rollup(p_as_of timestamptz) RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, ipam AS $$
DECLARE
    next_generation bigint;
    pending bigint[];
    expected_total bigint;
    written_total bigint;
    acknowledged bigint;
BEGIN
    -- Serialize even bootstrap when the head row does not exist. Readers never wait.
    LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF p_as_of IS NULL OR NOT isfinite(p_as_of)
       OR EXISTS (SELECT FROM ipam.rollup_head WHERE as_of > p_as_of) THEN
        RAISE EXCEPTION 'invalid or stale rollup time' USING ERRCODE = '22023';
    END IF;

    -- Claim before reading the source. IDs order this batch, not future eligibility:
    -- an earlier ID may commit after this snapshot. Never ACK a later arrival.
    SELECT ARRAY(
        SELECT o.audit_id FROM ipam.outbox o JOIN ipam.audit a ON a.id = o.audit_id
        WHERE o.published_at IS NULL AND a.changed_at <= p_as_of
        ORDER BY o.audit_id LIMIT 1024 FOR UPDATE OF o SKIP LOCKED
    ) INTO pending;

    -- Only COMMIT exposes this replacement. A failed build restores the prior
    -- head together with its cascaded rows, even when the new inventory is empty.
    DELETE FROM ipam.rollup_head RETURNING generation + 1 INTO next_generation;
    next_generation := coalesce(next_generation, 1);
    INSERT INTO ipam.rollup_head(generation, as_of) VALUES (next_generation, p_as_of);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rollup head not written' USING ERRCODE = '23514';
    END IF;

    -- One source statement keeps the same snapshot across all /24 batches,
    -- including under READ COMMITTED. Aggregate before advancing to the next block.
    WITH groups AS MATERIALIZED (
        SELECT b.vrf, b.block, g.*
        FROM (SELECT DISTINCT vrf, network(set_masklen(ip, 24)) AS block FROM ipam.address) b
        CROSS JOIN LATERAL (
            SELECT managing_department_code, using_department_code, department_code,
                   allocation, activity, count(*) AS count,
                   bit_or(set_bit(B'0'::bit(256), (ip - host(b.block)::inet)::int, 1)) AS members
            FROM ipam.inventory_at(b.vrf, b.block, p_as_of)
            WHERE history_complete
            GROUP BY managing_department_code, using_department_code, department_code,
                     allocation, activity
        ) g
    ), written AS (
        INSERT INTO ipam.rollup(generation, vrf, block, managing_department_code,
                                using_department_code, department_code, allocation, activity, count, members)
        SELECT next_generation, groups.* FROM groups
        RETURNING count
    )
    SELECT (SELECT sum(count) FROM groups), (SELECT sum(count) FROM written)
    INTO expected_total, written_total;
    IF expected_total IS DISTINCT FROM written_total THEN
        RAISE EXCEPTION 'rollup total mismatch' USING ERRCODE = '23514';
    END IF;

    UPDATE ipam.outbox SET published_at = clock_timestamp()
    WHERE audit_id = ANY(pending) AND published_at IS NULL;
    GET DIAGNOSTICS acknowledged = ROW_COUNT;
    IF acknowledged <> cardinality(pending) THEN
        RAISE EXCEPTION 'outbox acknowledgement mismatch' USING ERRCODE = '23514';
    END IF;
    RETURN next_generation;
END $$;
REVOKE ALL ON FUNCTION ipam.refresh_rollup(timestamptz) FROM PUBLIC;
COMMIT;
