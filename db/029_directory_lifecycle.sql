-- Common upgrade after 028. Keep directory keys for historical references,
-- including those from the optional account tables.
BEGIN;

ALTER TABLE ipam.access_user
    ADD COLUMN deleted_at timestamptz CHECK (isfinite(deleted_at)),
    ADD CONSTRAINT access_user_deleted_check
        CHECK (deleted_at IS NULL OR (NOT enabled AND subject <> 'access'));
ALTER TABLE ipam.department
    ADD COLUMN deleted_at timestamptz CHECK (isfinite(deleted_at));

-- Disabled users still belong to the current directory until deleted.
CREATE INDEX access_user_current ON ipam.access_user(subject) WHERE deleted_at IS NULL;
CREATE INDEX department_current ON ipam.department(code) WHERE deleted_at IS NULL;

COMMIT;
