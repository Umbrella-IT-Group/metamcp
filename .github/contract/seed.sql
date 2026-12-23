-- The namespace and the two endpoints that the contract test and the browser
-- check use, in their throwaway database, once the gateway has migrated it:
-- "open" asks for no credential, "keyed" asks for a key or a token.

INSERT INTO namespaces (name, user_id) VALUES ('contract', NULL);

INSERT INTO endpoints (name, namespace_uuid, enable_api_key_auth, enable_oauth, user_id)
SELECT e.name, n.uuid, e.auth, e.auth, NULL
FROM namespaces n, (VALUES ('open', false), ('keyed', true)) AS e(name, auth)
WHERE n.name = 'contract' AND n.user_id IS NULL;
