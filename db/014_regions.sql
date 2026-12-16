-- Complete /16 regions for non-map statistics. Preserve all three department
-- axes and both states: authorization is still applied by the requesting actor.
BEGIN;
LOCK TABLE ipam.rollup_head IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE ipam.rollup_region (
    generation bigint NOT NULL REFERENCES ipam.rollup_head ON DELETE CASCADE,
    vrf text NOT NULL,
    region cidr NOT NULL CHECK (family(region)=4 AND masklen(region)=16),
    managing_department_code text,
    using_department_code text,
    department_code text,
    allocation text NOT NULL,
    activity text NOT NULL,
    count bigint NOT NULL CHECK (count BETWEEN 1 AND 65536),
    UNIQUE NULLS NOT DISTINCT (generation,vrf,region,managing_department_code,
                               using_department_code,department_code,allocation,activity)
);
CREATE VIEW ipam.region_counts AS
SELECT generation,vrf,network(set_masklen(block::inet,16)) AS region,
       managing_department_code,using_department_code,department_code,
       allocation,activity,sum(count)::bigint AS count
FROM ipam.rollup GROUP BY 1,2,3,4,5,6,7,8;
INSERT INTO ipam.rollup_region SELECT * FROM ipam.region_counts;

-- Both publishers replace the generation with one INSERT. Rebuild from the
-- inserted rows in the same transaction before the outbox acknowledgement.
CREATE FUNCTION ipam.publish_regions() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, ipam AS $$
DECLARE expected bigint; written bigint;
BEGIN
    WITH regions AS MATERIALIZED (SELECT * FROM ipam.region_counts),
    inserted AS (
        INSERT INTO ipam.rollup_region SELECT * FROM regions RETURNING count
    )
    SELECT (SELECT sum(count) FROM regions), (SELECT sum(count) FROM inserted)
    INTO expected, written;
    IF expected IS DISTINCT FROM written THEN
        RAISE EXCEPTION 'incomplete regional publication' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER publish_regions AFTER INSERT ON ipam.rollup
    FOR EACH STATEMENT EXECUTE FUNCTION ipam.publish_regions();
COMMIT;
