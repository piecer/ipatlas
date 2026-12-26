-- Keyset scans for individual address requests only. No changes to stored receipts.
BEGIN;
CREATE INDEX address_requests_by_owner
    ON ipam.change_request (requester, (payload->>'vrf'), requested_at DESC, change_id DESC)
    WHERE payload->>'action' IN ('ASSIGN','RESERVE','RELEASE','FINALIZE','COMPENSATE');
CREATE INDEX address_requests_pending
    ON ipam.change_request ((payload->>'vrf'), requested_at DESC, change_id DESC)
    WHERE audit_id IS NULL AND payload->>'action' IN ('ASSIGN','RESERVE','RELEASE','FINALIZE','COMPENSATE');
COMMIT;
