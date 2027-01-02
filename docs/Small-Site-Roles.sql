-- Example for a NEW dedicated PG17 account DB (032 + 016 + 017).
-- Review cluster-wide role names and existing privileges before running once.
-- No logins, credentials, memberships, ownership or application writes are installed.
BEGIN;
CREATE ROLE ipatlas_web_read NOLOGIN;
CREATE ROLE ipatlas_publish NOLOGIN;
CREATE ROLE ipatlas_inspect NOLOGIN;
GRANT USAGE ON SCHEMA ipam TO ipatlas_web_read, ipatlas_publish, ipatlas_inspect;
GRANT SELECT ON ipam.address, ipam.address_lifecycle, ipam.allocation, ipam.prefix,
    ipam.department_history, ipam.policy_history, ipam.observation_scope, ipam.coverage_interval,
    ipam.observation_event, ipam.observation_legacy, ipam.last_observation,
    ipam.rollup_head, ipam.rollup, ipam.rollup_region
    TO ipatlas_web_read, ipatlas_publish, ipatlas_inspect;
GRANT EXECUTE ON FUNCTION ipam.inventory_at(text,cidr,timestamptz), ipam.ledger_at(text,cidr,timestamptz),
    ipam.require_evidence_reader(), ipam.evidence_at(bigint,timestamptz),
    ipam.replay_faults(ipam.replay_fact[],timestamptz,timestamptz,integer),
    ipam.scope_issue(text,integer,timestamptz), ipam.address_activity(bigint,timestamptz,text)
    TO ipatlas_web_read, ipatlas_publish, ipatlas_inspect;
GRANT SELECT(version,local_only) ON ipam.login_profile TO ipatlas_web_read, ipatlas_publish, ipatlas_inspect;
GRANT SELECT(subject,must_change) ON ipam.login_user TO ipatlas_publish, ipatlas_inspect;
GRANT SELECT ON ipam.vrf, ipam.department, ipam.pool, ipam.pool_leaf, ipam.access_state,
    ipam.access_group, ipam.access_user, ipam.access_member, ipam.access_grant TO ipatlas_web_read, ipatlas_inspect;
GRANT SELECT ON ipam.region_counts TO ipatlas_publish, ipatlas_inspect;
GRANT SELECT(audit_id,published_at) ON ipam.outbox TO ipatlas_publish, ipatlas_inspect;
GRANT SELECT(operation,scope_id,generation,as_of) ON ipam.observation_audit TO ipatlas_inspect;

-- Portal without --enable-writes. FOR SHARE needs an UPDATE privilege even on reads.
GRANT UPDATE(revision) ON ipam.access_state TO ipatlas_web_read;
GRANT SELECT ON ipam.access_audit, ipam.release_hold, ipam.release_blocker, ipam.change_request,
    ipam.audit TO ipatlas_web_read;
-- 암호문(sealed) 포함. 발행·점검 역할에는 허용하지 않는다.
GRANT SELECT ON ipam.probe, ipam.probe_audit TO ipatlas_web_read;
GRANT SELECT, INSERT, UPDATE ON ipam.login_user TO ipatlas_web_read;
GRANT SELECT, INSERT, UPDATE, DELETE ON ipam.login_session, ipam.login_attempt TO ipatlas_web_read;
GRANT SELECT, INSERT(request_id,action,actor,target,outcome) ON ipam.login_audit TO ipatlas_web_read;

-- Standard audited publisher, not bulk, intake, or account provisioning.
GRANT UPDATE(version) ON ipam.login_profile TO ipatlas_publish;
GRANT EXECUTE ON FUNCTION ipam.refresh_rollup(timestamptz) TO ipatlas_publish;
GRANT SELECT(id,changed_at) ON ipam.audit TO ipatlas_publish;
GRANT UPDATE(published_at) ON ipam.outbox TO ipatlas_publish;
GRANT INSERT, DELETE ON ipam.rollup_head TO ipatlas_publish;
GRANT INSERT ON ipam.rollup, ipam.rollup_region TO ipatlas_publish;
GRANT SELECT(id), INSERT(ticket,operation,scope_id,generation,as_of,sha256,accepted,duplicates,quarantined)
    ON ipam.observation_audit TO ipatlas_publish;
COMMIT;
