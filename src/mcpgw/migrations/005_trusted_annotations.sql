-- An admin can declare that a server's tool annotations (readOnlyHint,
-- destructiveHint, ...) are trustworthy. Clients treat them as untrusted
-- hints otherwise (review D). Off by default.
ALTER TABLE servers ADD COLUMN trusted_annotations boolean NOT NULL DEFAULT false;
