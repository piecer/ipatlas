-- Optional operator receipt ledger. Installed only by ops.observations install.
CREATE TABLE ipam.observation_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor name NOT NULL DEFAULT session_user,
    ticket text NOT NULL CHECK (ticket ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$'),
    operation text NOT NULL CHECK (operation IN ('register','events','coverage','publish')),
    scope_id text REFERENCES ipam.observation_scope,
    sha256 bytea CHECK (octet_length(sha256) = 32),
    accepted integer CHECK (accepted >= 0),
    duplicates integer CHECK (duplicates >= 0),
    quarantined integer CHECK (quarantined >= 0),
    generation bigint CHECK (generation > 0),
    as_of timestamptz CHECK (isfinite(as_of)),
    CHECK ((operation = 'publish') = (scope_id IS NULL)),
    CHECK (num_nonnulls(generation,as_of) = CASE WHEN operation = 'publish' THEN 2 ELSE 0 END),
    CHECK (num_nonnulls(sha256,accepted,duplicates,quarantined) =
           CASE WHEN operation IN ('events','coverage') THEN 4 ELSE 0 END),
    CHECK (accepted + duplicates + quarantined BETWEEN 1 AND 10000)
);
CREATE UNIQUE INDEX observation_registered ON ipam.observation_audit(scope_id) WHERE operation = 'register';
REVOKE ALL ON ipam.observation_audit FROM PUBLIC;
