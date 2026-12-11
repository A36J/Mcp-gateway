-- Hosts an admin confirmed for the token endpoint and issuer, when they differ
-- from the pinned sign-in host (e.g. accounts.google.com vs oauth2.googleapis.com).
ALTER TABLE servers ADD COLUMN sign_in_token_hosts text[] NOT NULL DEFAULT '{}';
