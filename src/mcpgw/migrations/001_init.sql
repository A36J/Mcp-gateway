-- Catalog: the last good catalog loaded from the signed feed.
CREATE TABLE catalog_state (
    id                  int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    feed_url            text,
    version             text,        -- catalog version currently loaded
    sequence            bigint,      -- index.json sequence, for rollback protection
    sha256              text,        -- sha256 of the loaded catalog.json
    index_etag          text,
    index_last_modified text,
    loaded_at           timestamptz, -- when the current version was loaded
    last_check_at       timestamptz, -- last poll attempt
    last_success_at     timestamptz, -- last poll that ended without error
    last_error          text,
    failure_count       int NOT NULL DEFAULT 0,
    skipped             jsonb NOT NULL DEFAULT '[]'  -- invalid entries in the loaded version
);
INSERT INTO catalog_state (id) VALUES (1);

CREATE TABLE catalog_entries (
    id              text PRIMARY KEY,   -- recipe id; servers link to it
    name            text NOT NULL,      -- server.json name
    version         text NOT NULL,      -- server.json version (semver)
    sha256          text NOT NULL,      -- hash of the canonical entry JSON
    catalog_version text NOT NULL,      -- catalog version it was last seen in
    document        jsonb NOT NULL,     -- the server.json as published
    removed_at      timestamptz         -- set when the entry left the feed
);

CREATE TABLE servers (
    id                     uuid PRIMARY KEY,
    slug                   text NOT NULL UNIQUE,
    title                  text NOT NULL,
    description            text NOT NULL DEFAULT '',
    catalog_entry_id       text,          -- null for manual servers
    catalog_version        text,          -- entry version applied; null for manual
    catalog_sha256         text,          -- entry hash applied
    catalog_document       jsonb,         -- the entry as applied, for update diffs
    detached_at            timestamptz,   -- entry left the feed while in use
    url                    text NOT NULL, -- resolved upstream URL
    inputs                 jsonb NOT NULL DEFAULT '{}',
    auth_method            text NOT NULL,
    auth_config            jsonb NOT NULL,
    client_secret_enc      text,          -- encrypted; never returned by any API
    oauth_endpoints        jsonb,         -- explicit endpoints (entry `oauth` block)
    sign_in_host           text,          -- the pin: expected sign-in host
    sign_in_status         text NOT NULL DEFAULT 'pending',  -- pending | ok | mismatch
    sign_in_last_seen      text,
    sign_in_checked_at     timestamptz,
    grants                 text[] NOT NULL DEFAULT '{}',
    allowed_tools          text[] NOT NULL DEFAULT '{}',
    known_tools            jsonb NOT NULL DEFAULT '[]',  -- tools seen upstream
    created_by             text NOT NULL,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX servers_catalog_entry ON servers (catalog_entry_id);
CREATE INDEX servers_grants ON servers USING gin (grants);

CREATE TABLE audit_log (
    id               bigserial PRIMARY KEY,
    at               timestamptz NOT NULL DEFAULT now(),
    user_id          text NOT NULL,
    server_id        uuid NOT NULL,
    server_slug      text NOT NULL,
    tool             text NOT NULL,
    outcome          text NOT NULL,
    latency_ms       int NOT NULL,
    protocol_version text,
    error            text,
    arguments        jsonb           -- only when MCPGW_AUDIT_LOG_ARGUMENTS=true
);
CREATE INDEX audit_server_at ON audit_log (server_id, at DESC);
CREATE INDEX audit_user_at ON audit_log (user_id, at DESC);
CREATE INDEX audit_at ON audit_log (at DESC);
