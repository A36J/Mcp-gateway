-- The audit log covers resources/read and prompts/get as well as tools/call.
ALTER TABLE audit_log ADD COLUMN method text NOT NULL DEFAULT 'tools/call';
