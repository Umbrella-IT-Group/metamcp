-- Seed for the MCP conformance job: one fixture backend, one namespace, one
-- mapping, one endpoint and one API key, in a THROWAWAY database, before the
-- gateway boots. run.sh passes the key's hash and last four characters as the
-- psql variables key_hash and last4; the key itself never reaches this file.
--
-- SQL and not the admin API: that would need an administrator and a minted
-- admin-plane key first.
--
-- Idempotent: a second run changes nothing but the key, which is new each run.
-- Throwaway databases only: the guard below refuses any other database, because
-- the gateway's bootstrap and idle warmup also write to whatever they boot on.

DO $guard$
BEGIN
  IF current_database() !~ '(_test$|^conformance)'
     AND coalesce(current_setting('conformance.allow_db', true), '') <> '1' THEN
    RAISE EXCEPTION 'seed.sql refuses to run in database "%": not a throwaway database', current_database();
  END IF;
END
$guard$;

INSERT INTO mcp_servers (name, type, url, user_id)
SELECT 'Fixture', 'STREAMABLE_HTTP'::mcp_server_type, 'http://127.0.0.1:3901/mcp', NULL
WHERE NOT EXISTS (SELECT 1 FROM mcp_servers WHERE name = 'Fixture' AND user_id IS NULL);

INSERT INTO namespaces (name, user_id)
SELECT 'conformance', NULL
WHERE NOT EXISTS (SELECT 1 FROM namespaces WHERE name = 'conformance' AND user_id IS NULL);

INSERT INTO namespace_server_mappings (namespace_uuid, mcp_server_uuid, status)
SELECT n.uuid, s.uuid, 'ACTIVE'::mcp_server_status
FROM namespaces n, mcp_servers s
WHERE n.name = 'conformance' AND n.user_id IS NULL
  AND s.name = 'Fixture' AND s.user_id IS NULL
ON CONFLICT (namespace_uuid, mcp_server_uuid) DO NOTHING;

INSERT INTO endpoints (name, namespace_uuid, enable_api_key_auth, enable_oauth, user_id)
SELECT 'conformance', n.uuid, true, false, NULL
FROM namespaces n
WHERE n.name = 'conformance' AND n.user_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM endpoints WHERE name = 'conformance');

DELETE FROM api_keys WHERE name = 'conformance' AND user_id IS NULL;

INSERT INTO api_keys (name, key_hash, last4, user_id)
VALUES ('conformance', :'key_hash', :'last4', NULL);
