-- Common upgrade after 030. Keep job content, its generated SHA and audit history.
BEGIN;

-- Native cidr rejects host bits. Counts include network and broadcast addresses.
ALTER TABLE ipam.export_job
    DROP CONSTRAINT export_job_cidr_check,
    DROP CONSTRAINT export_job_row_count_check,
    DROP CONSTRAINT export_job_content_check,
    ADD CONSTRAINT export_job_wide_cidr_check
        CHECK (family(cidr) = 4 AND masklen(cidr) BETWEEN 16 AND 32),
    ADD CONSTRAINT export_job_wide_row_count_check
        CHECK (row_count BETWEEN 0 AND 65536 AND row_count <= (1 << (32 - masklen(cidr)))),
    ADD CONSTRAINT export_job_wide_content_check
        CHECK (octet_length(content) BETWEEN 1 AND CASE WHEN masklen(cidr) < 24 THEN 16777216 ELSE 65536 END);

-- Validate each event's own scope, including after the job's CSV has expired.
ALTER TABLE ipam.export_audit
    DROP CONSTRAINT export_audit_row_count_check,
    ADD CONSTRAINT export_audit_wide_cidr_check
        CHECK (family(cidr) = 4 AND masklen(cidr) BETWEEN 16 AND 32),
    ADD CONSTRAINT export_audit_wide_row_count_check
        CHECK (row_count BETWEEN 0 AND 65536 AND row_count <= (1 << (32 - masklen(cidr))));

COMMIT;
