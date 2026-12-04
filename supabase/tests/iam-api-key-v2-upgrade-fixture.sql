\set ON_ERROR_STOP on
BEGIN;
-- Deliberately legacy, unbound data. Both keys must remain byte-for-byte
-- unchanged; only the bounded read key may authenticate through v2.
INSERT INTO iam.api_keys(id,tenant_id,service_account_id,visible_prefix,secret_hash,
    hash_key_version,scopes,ip_allowlist,send_authorization_expires_at,expires_at,created_at)
VALUES
    ('a0801000-0000-4000-8000-000000000001','40000000-0000-4000-8000-00000000000a',
     '50000000-0000-4000-8000-00000000000a','smsk_v1_f1b_upgrade_read',decode(repeat('8a',32),'hex'),
     1,ARRAY['message.read'],ARRAY['192.0.2.0/24']::cidr[],NULL,
     statement_timestamp()+interval '1 hour',statement_timestamp()),
    ('a0801000-0000-4000-8000-000000000002','40000000-0000-4000-8000-00000000000a',
     '50000000-0000-4000-8000-00000000000a','smsk_v1_f1b_upgrade_send',decode(repeat('8b',32),'hex'),
     1,ARRAY['message.send'],ARRAY['192.0.2.0/24']::cidr[],statement_timestamp()+interval '30 minutes',
     statement_timestamp()+interval '1 hour',statement_timestamp());
COMMIT;
