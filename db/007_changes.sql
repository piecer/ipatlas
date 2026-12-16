-- Apply after the v1 ledger and commands. Application transactions own commit.
BEGIN;
-- A policy version is scoped to a VRF; never manufacture an address
-- version or use a representative host for a prefix-only change.
ALTER TABLE ipam.audit
    ALTER COLUMN address_id DROP NOT NULL,
    ADD COLUMN policy_vrf text REFERENCES ipam.vrf,
    ADD CONSTRAINT audit_one_subject CHECK (num_nonnulls(address_id, policy_vrf) = 1),
    ADD CONSTRAINT audit_policy_version UNIQUE (policy_vrf, version);
-- v1 outbox entries remain readable and need no synthetic v2 envelope.
ALTER TABLE ipam.outbox ADD COLUMN event jsonb;

CREATE TABLE ipam.change_request (
    change_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    requester text NOT NULL CHECK (btrim(requester) <> ''),
    request_key uuid NOT NULL,
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    original_departments text[] NOT NULL,
    diff_hash text NOT NULL CHECK (diff_hash ~ '^[0-9a-f]{64}$'),
    affected_count integer NOT NULL CHECK (affected_count BETWEEN 0 AND 256),
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    approver text CHECK (btrim(approver) <> '' AND approver <> requester),
    approved_at timestamptz,
    audit_id bigint UNIQUE REFERENCES ipam.audit,
    UNIQUE (requester, request_key),
    CHECK (isfinite(requested_at) AND isfinite(expires_at) AND expires_at > requested_at),
    CHECK (num_nonnulls(approver, approved_at, audit_id) IN (0, 3)),
    CHECK (approved_at >= requested_at AND approved_at < expires_at)
);
COMMIT;
