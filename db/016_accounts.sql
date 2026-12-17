-- Optional account profile, installed explicitly in one transaction by ops.accounts.
-- Never seed a password, an access grant or a web bootstrap endpoint here.
CREATE TABLE ipam.login_profile (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL CHECK (version = 1),
    local_only boolean NOT NULL
);
CREATE TABLE ipam.login_user (
    subject text PRIMARY KEY REFERENCES ipam.access_user,
    verifier text NOT NULL CHECK (verifier LIKE '$argon2id$%'),
    must_change boolean NOT NULL,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
CREATE TABLE ipam.login_session (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject text NOT NULL REFERENCES ipam.login_user,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    issued_at timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    idle_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (issued_at <= last_seen AND last_seen < idle_at AND idle_at <= expires_at AND isfinite(expires_at))
);
CREATE INDEX sessions_by_subject ON ipam.login_session(subject, issued_at DESC);
CREATE TABLE ipam.login_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    request_id uuid NOT NULL,
    actor text REFERENCES ipam.access_user,
    target text REFERENCES ipam.access_user,
    action text NOT NULL CHECK (action IN ('bootstrap','login','logout','password','reset','revoke','revoke_all','access','denied')),
    outcome text NOT NULL CHECK (outcome IN ('success','denied','limited'))
);
CREATE INDEX login_audit_actor ON ipam.login_audit(actor,id DESC);
CREATE INDEX login_audit_target ON ipam.login_audit(target,id DESC);
CREATE TABLE ipam.login_attempt (
    attempt_id uuid PRIMARY KEY,
    username_hash bytea NOT NULL CHECK (octet_length(username_hash) = 32),
    source_hash bytea NOT NULL CHECK (octet_length(source_hash) = 32),
    reserved_at timestamptz NOT NULL,
    pending boolean NOT NULL DEFAULT true
);
REVOKE ALL ON ipam.login_profile, ipam.login_user, ipam.login_session, ipam.login_audit, ipam.login_attempt FROM PUBLIC;
