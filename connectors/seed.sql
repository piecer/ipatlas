-- Synthetic, disposable database only. Run once after db/004_observation.sql.
BEGIN;
INSERT INTO ipam.vrf(vrf) VALUES ('ingest-demo');
INSERT INTO ipam.address(vrf, ip) VALUES
    ('ingest-demo', '192.0.2.5'), ('ingest-demo', '192.0.2.6');
INSERT INTO ipam.observation_scope
    (scope_id, source, vrf, network, mandatory, freshness_seconds, evidence_type)
VALUES ('example-v4', 'flow-example', 'ingest-demo', '192.0.2.0/24', true, 300, 'FLOW_SRC');

-- Only the fixture simulates completed collection. In a real feed use its actual watermark.
INSERT INTO ipam.coverage_interval
    (scope_id, start_at, end_at, completed_at, quality, reason)
VALUES ('example-v4', statement_timestamp() - interval '744 hours',
        statement_timestamp(), statement_timestamp(), 'COMPLETE', 'OK');
COMMIT;