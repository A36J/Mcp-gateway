-- Admin changes to servers, kept next to audit_log (review C). Never holds a
-- secret: a client secret appears only as "set", "changed" or "removed".
-- server_id has no foreign key, so the record of a deletion survives it.
-- Not pruned by the audit retention job.
CREATE TABLE admin_actions (
    id         bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL,
    action     text NOT NULL,
    server_id  uuid,
    changes    jsonb NOT NULL
);
CREATE INDEX admin_actions_server_at ON admin_actions (server_id, at DESC);
CREATE INDEX admin_actions_at ON admin_actions (at DESC);
