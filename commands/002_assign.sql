-- PoC only: call from a trusted service after scope, approval and safety checks.
BEGIN;
CREATE TABLE ipam.command_receipt (
    actor text NOT NULL,
    request_id uuid NOT NULL,
    payload jsonb NOT NULL,
    audit_id bigint UNIQUE REFERENCES ipam.audit,
    PRIMARY KEY (actor, request_id)
);

-- Same actor/key and payload returns the original audit id, including after a retry.
-- In READ COMMITTED, competing inserts wait for the transaction that owns the key.
CREATE FUNCTION ipam.assign_free(
    p_vrf text, p_ip inet, p_expected bigint, p_department text, p_purpose text,
    p_actor text, p_reason text, p_key uuid
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, ipam AS $$
DECLARE
    saved ipam.command_receipt%ROWTYPE;
    addr ipam.address%ROWTYPE;
    body jsonb;
    result_id bigint;
    effective timestamptz;
BEGIN
    IF p_ip IS NULL OR family(p_ip) <> 4 OR masklen(p_ip) <> 32
       OR p_expected IS NULL OR p_expected < 0 OR p_key IS NULL
       OR NULLIF(btrim(p_vrf), '') IS NULL OR NULLIF(btrim(p_department), '') IS NULL
       OR NULLIF(btrim(p_purpose), '') IS NULL OR NULLIF(btrim(p_actor), '') IS NULL
       OR NULLIF(btrim(p_reason), '') IS NULL THEN
        RAISE EXCEPTION 'invalid_input' USING ERRCODE = '22023';
    END IF;
    body := jsonb_build_object('command','assign_free','vrf',p_vrf,'ip',host(p_ip),
        'expected',p_expected,'department',p_department,'purpose',p_purpose,'reason',p_reason);
    INSERT INTO ipam.command_receipt(actor, request_id, payload)
    VALUES (p_actor, p_key, body) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN
        SELECT * INTO STRICT saved FROM ipam.command_receipt
        WHERE actor = p_actor AND request_id = p_key;
        IF saved.payload <> body OR saved.audit_id IS NULL THEN
            RAISE EXCEPTION 'idempotency_conflict' USING ERRCODE = 'P1001';
        END IF;
        RETURN saved.audit_id;
    END IF;

    SELECT * INTO addr FROM ipam.address WHERE vrf = p_vrf AND ip = p_ip FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'unknown_address' USING ERRCODE = 'P1002'; END IF;
    IF addr.version <> p_expected THEN
        RAISE EXCEPTION 'version_conflict' USING ERRCODE = 'P1003';
    END IF;
    effective := clock_timestamp();
    -- An unbounded new assignment would also overlap any future reservation.
    IF EXISTS (SELECT FROM ipam.allocation WHERE address_id = addr.id
               AND (valid_to IS NULL OR valid_to > effective)) THEN
        RAISE EXCEPTION 'not_free' USING ERRCODE = 'P1004';
    END IF;
    IF EXISTS (SELECT FROM ipam.last_observation WHERE address_id = addr.id
               AND seen_at >= effective - interval '720 hours') THEN
        RAISE EXCEPTION 'recent_evidence' USING ERRCODE = 'P1005';
    END IF;
    INSERT INTO ipam.allocation(address_id, state, department_code, purpose, valid_from)
    VALUES (addr.id, 'ASSIGNED', p_department, p_purpose, effective);
    UPDATE ipam.address SET version = version + 1 WHERE id = addr.id;
    INSERT INTO ipam.audit(address_id, version, actor, reason, changed_at, before_data, after_data)
    VALUES (addr.id, addr.version + 1, p_actor, p_reason, effective,
            jsonb_build_object('allocation','FREE','version',addr.version),
            body || jsonb_build_object('allocation','ASSIGNED','version',addr.version + 1))
    RETURNING id INTO result_id;
    INSERT INTO ipam.outbox(audit_id) VALUES(result_id);
    UPDATE ipam.command_receipt SET audit_id = result_id
        WHERE actor = p_actor AND request_id = p_key;
    RETURN result_id;
END $$;
REVOKE ALL ON FUNCTION ipam.assign_free(text, inet, bigint, text, text, text, text, uuid) FROM PUBLIC;
COMMIT;
