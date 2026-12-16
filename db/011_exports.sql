-- Private, bounded artifacts. Keep the idempotency record after discarding the CSV.
BEGIN;
CREATE TABLE ipam.export_job (
    job_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner text NOT NULL REFERENCES ipam.access_user(subject),
    request_key uuid NOT NULL,
    request_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    vrf text NOT NULL REFERENCES ipam.vrf CHECK (length(vrf) BETWEEN 1 AND 64),
    cidr cidr NOT NULL CHECK (family(cidr) = 4 AND masklen(cidr) BETWEEN 24 AND 32),
    reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 200),
    department_code text CHECK (length(department_code) BETWEEN 1 AND 64),
    allocation text CHECK (allocation IN ('ASSIGNED','FREE','RESERVED','BLOCKED')),
    activity text CHECK (activity IN ('SEEN','QUIET','UNKNOWN')),
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '15 minutes',
    generated_at timestamptz CHECK (generated_at >= requested_at),
    status text NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED','READY','FAILED','EXPIRED')),
    row_count integer CHECK (row_count BETWEEN 0 AND 256),
    content bytea CHECK (octet_length(content) BETWEEN 1 AND 65536),
    sha256 text GENERATED ALWAYS AS (encode(sha256(content), 'hex')) STORED,
    UNIQUE (owner, request_key),
    CHECK (isfinite(requested_at) AND isfinite(expires_at) AND expires_at <= requested_at + interval '15 minutes'),
    CHECK (CASE WHEN status = 'READY' THEN num_nonnulls(row_count,content,generated_at) = 3
                ELSE num_nonnulls(row_count,content,generated_at) = 0 END)
);
CREATE INDEX export_pending ON ipam.export_job (requested_at, job_id) WHERE status = 'QUEUED';
CREATE INDEX export_expiry ON ipam.export_job (expires_at, job_id) WHERE status = 'READY';

CREATE TABLE ipam.export_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES ipam.export_job,
    request_id uuid NOT NULL,
    actor text NOT NULL REFERENCES ipam.access_user(subject),
    action text NOT NULL CHECK (action IN ('REQUESTED','READY','FAILED','DOWNLOADED')),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    vrf text NOT NULL,
    cidr cidr NOT NULL,
    reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 200),
    row_count integer CHECK (row_count BETWEEN 0 AND 256),
    CHECK ((action IN ('READY','DOWNLOADED')) = (row_count IS NOT NULL))
);
CREATE INDEX export_events ON ipam.export_audit (job_id, id);
COMMIT;
