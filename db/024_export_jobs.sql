-- Owner-only history includes expired jobs, not just the active worker queue.
BEGIN;
CREATE INDEX export_jobs_by_owner
    ON ipam.export_job (owner, vrf, policy_revision, requested_at DESC, job_id DESC);
COMMIT;
