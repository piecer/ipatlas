-- Optional, once after Small-Site-Roles.sql on a dedicated PG17 account DB.
-- For a separate, trusted HTTPS service login during approved change windows.
BEGIN;
CREATE ROLE ipatlas_web_write NOLOGIN IN ROLE ipatlas_web_read;

-- Existing authentication and read permissions come from ipatlas_web_read.
GRANT DELETE ON ipam.login_user TO ipatlas_web_write;
GRANT INSERT(subject,name,enabled), UPDATE(name,enabled,deleted_at) ON ipam.access_user TO ipatlas_web_write;
GRANT INSERT, UPDATE(name,parent_id), DELETE ON ipam.access_group TO ipatlas_web_write;
GRANT INSERT, DELETE ON ipam.access_member TO ipatlas_web_write;
GRANT INSERT(group_id,vrf,cidr,department_code,actions), UPDATE(vrf,cidr,department_code,actions), DELETE
    ON ipam.access_grant TO ipatlas_web_write;
GRANT INSERT(revision,request_id,actor,op,target,reason,before_data,after_data)
    ON ipam.access_audit TO ipatlas_web_write;
GRANT INSERT, UPDATE, DELETE ON ipam.probe TO ipatlas_web_write;
GRANT INSERT ON ipam.probe_audit TO ipatlas_web_write;
GRANT INSERT(vrf,management_cidr), UPDATE(management_cidr,deleted_at) ON ipam.vrf TO ipatlas_web_write;
GRANT INSERT(code,name), UPDATE(name,deleted_at) ON ipam.department TO ipatlas_web_write;
GRANT INSERT(code,name,parent_code,valid_from), UPDATE(valid_to) ON ipam.department_history TO ipatlas_web_write;

-- Explicit table locks serialize approval with collection, including absent rows.
-- MAINTAIN is not a row-write grant. Do not grant this role to portal users.
GRANT MAINTAIN ON ipam.observation_event, ipam.last_observation, ipam.observation_legacy,
    ipam.observation_scope, ipam.coverage_interval, ipam.release_blocker,
    ipam.address, ipam.allocation, ipam.prefix, ipam.policy_history, ipam.address_lifecycle,
    ipam.department, ipam.department_history, ipam.pool, ipam.change_request, ipam.release_hold,
    ipam.audit, ipam.export_job TO ipatlas_web_write;
GRANT INSERT ON ipam.pool, ipam.release_hold TO ipatlas_web_write;
GRANT INSERT, DELETE ON ipam.pool_leaf TO ipatlas_web_write;
GRANT INSERT(vrf,ip,pool_root), UPDATE(version) ON ipam.address TO ipatlas_web_write;
GRANT INSERT(address_id,valid_from), UPDATE(valid_to) ON ipam.address_lifecycle TO ipatlas_web_write;
GRANT INSERT(address_id,state,department_code,purpose,valid_from,valid_to,pool_boundary), UPDATE(valid_to)
    ON ipam.allocation TO ipatlas_web_write;
GRANT INSERT(vrf,network,department_code,valid_from), UPDATE(valid_to) ON ipam.prefix TO ipatlas_web_write;
GRANT INSERT(vrf,version,valid_from), UPDATE(valid_to) ON ipam.policy_history TO ipatlas_web_write;
GRANT INSERT(requester,request_key,payload,original_departments,diff_hash,affected_count,requested_at,expires_at),
    UPDATE(approver,approved_at,audit_id) ON ipam.change_request TO ipatlas_web_write;
GRANT INSERT(address_id,policy_vrf,version,actor,reason,changed_at,before_data,after_data)
    ON ipam.audit TO ipatlas_web_write;
GRANT SELECT(audit_id,published_at), INSERT(audit_id,event) ON ipam.outbox TO ipatlas_web_write;

-- The writable service also runs the export worker, even with no queued requests.
GRANT SELECT, INSERT(owner,request_key,request_id,policy_revision,vrf,cidr,reason,department_code,allocation,activity),
    UPDATE(status,generated_at,row_count,content) ON ipam.export_job TO ipatlas_web_write;
GRANT SELECT, INSERT(job_id,request_id,actor,action,vrf,cidr,reason,row_count) ON ipam.export_audit TO ipatlas_web_write;
COMMIT;
