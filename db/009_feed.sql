-- One append-only synthetic snapshot stream per registered pilot scope.
BEGIN;
CREATE TABLE ipam.feed_checkpoint (
    scope_id text PRIMARY KEY REFERENCES ipam.observation_scope CHECK (scope_id = 'pilot:core'),
    last_seq integer NOT NULL CHECK (last_seq BETWEEN 1 AND 10000),
    prefix_sha256 bytea NOT NULL CHECK (octet_length(prefix_sha256) = 32),
    tainted boolean NOT NULL  -- No automatic clearance for a quarantined immutable prefix.
);
COMMIT;
