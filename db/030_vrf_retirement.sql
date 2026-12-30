-- Keep the VRF key and its policy history after retiring an empty domain.
BEGIN;

ALTER TABLE ipam.vrf
    ADD COLUMN deleted_at timestamptz CHECK (isfinite(deleted_at));
CREATE INDEX vrf_current ON ipam.vrf(vrf) WHERE deleted_at IS NULL;

COMMIT;
