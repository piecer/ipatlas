-- Optional, once after Small-Site-Roles.sql. Use a separate trusted reviewer
-- login: these columns include business payloads. No service or writer grants.
BEGIN;
CREATE ROLE ipatlas_handover NOLOGIN IN ROLE ipatlas_inspect;
GRANT SELECT(change_id,requester,payload,diff_hash,affected_count,requested_at,expires_at,approver,approved_at,audit_id)
    ON ipam.change_request TO ipatlas_handover;
GRANT SELECT(id,address_id,policy_vrf,actor,version,changed_at,after_data) ON ipam.audit TO ipatlas_handover;
GRANT SELECT(request_id,actor,op,target,at,after_data) ON ipam.access_audit TO ipatlas_handover;
GRANT SELECT(release_id,address_id,released_at) ON ipam.release_hold TO ipatlas_handover;
GRANT SELECT(at) ON ipam.observation_audit TO ipatlas_handover;
GRANT SELECT(event) ON ipam.outbox TO ipatlas_handover;
GRANT EXECUTE ON FUNCTION ipam.ledger_prefix_at(text,inet,timestamptz) TO ipatlas_handover;
COMMIT;
