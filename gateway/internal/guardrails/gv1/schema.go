package gv1

import _ "embed"

// Schema is the published JSON Schema of the payload and the verdict
// (GET /api/guardrails/webhook/schema).
//
//go:embed schema.json
var Schema []byte
