export type AuthMethod = "none" | "oauth_cimd" | "oauth_dcr" | "oauth_org_app" | "api_key";
export const METHOD_LABELS: Record<AuthMethod, string> = {
  none: "No auth",
  oauth_cimd: "OAuth (Client ID Metadata Document)",
  oauth_dcr: "OAuth (Dynamic Client Registration, deprecated)",
  oauth_org_app: "OAuth (organization app)",
  api_key: "API key (per user)",
};

export interface KeyField { key: string; label: string; secret: boolean }

export interface RecipeAuth {
  method: AuthMethod;
  scopes?: string[];
  client?: "public" | "confidential";
  help?: string | null;
  header?: string;
  scheme?: string | null;
  fields?: KeyField[];
  prerequisites?: string | null;
}

export interface InputExtra {
  label: string;
  pattern?: string | null;
  choices?: Record<string, { label: string; sets: Record<string, string> }> | null;
  help?: string | null;
  placeholder?: string | null;
}

export interface CatalogSummary {
  id: string; name: string; version: string; title: string | null; description: string | null;
  websiteUrl: string | null; tags: string[]; auth_methods: AuthMethod[]; catalog_version: string;
}

export interface CatalogDetail extends CatalogSummary {
  recipe: { id: string; inputs: Record<string, InputExtra>; sign_in_host: string | null; auth: RecipeAuth[];
            read_tools: string[]; tags: string[]; upgrade_note: string | null };
  variables: Record<string, { description?: string; default?: string; isRequired?: boolean; choices?: string[] }>;
  url_template: string;
  servers_using: number;
}

export interface CatalogStatus {
  version: string | null; loaded_at: string | null; last_check_at: string | null; last_success_at: string | null;
  last_error: string | null; failure_count: number; entry_count: number; feed_url: string | null;
  skipped: { id: string | null; name: string | null; error: string; index: number }[];
}

export interface Server {
  id: string; etag: string; slug: string; trusted_annotations: boolean; title: string; description: string;
  source: "catalog" | "manual" | "detached";
  catalog_entry_id: string | null; catalog_version: string | null; url: string; inputs: Record<string, string>;
  auth_method: AuthMethod; auth_config: Record<string, unknown> & { scopes?: string[] };
  client_secret_set: boolean;
  sign_in: { expected_host: string | null; status: "pending" | "ok" | "mismatch"; last_seen_host: string | null; checked_at: string | null;
             differs_from_mcp_host: boolean };
  grants: string[]; allowed_tools: string[];
  known_tools: { name: string; description: string; first_seen: string }[];
  update_available: boolean; available_version: string | null; created_at: string; updated_at: string;
}

export interface DiffChange { field: string; old: unknown; new: unknown; credential_affecting: boolean }
export interface UpdateDiff {
  current_version: string; available_version: string; update_available: boolean; removed: boolean;
  changes: DiffChange[]; credential_affecting: boolean; upgrade_note: string | null; warning: string | null;
  auth_method_dropped: boolean; new_inputs: string[]; unresolved_inputs: string | null;
}

export interface DetectMethod {
  method: AuthMethod; usable: boolean; reason: string | null; clients?: ("public" | "confidential")[]; deprecated?: string;
  defaults?: { header: string; scheme: string; fields: KeyField[] }; note?: string;
}
export interface DetectResult {
  url: string;
  connect: { ok: boolean; status: number | null; protocol_version: string | null; era: string | null;
             server_info: { name?: string; version?: string } | null; tools: { name: string; description?: string }[] | null;
             error: string | null };
  authorization_server: { issuer: string; authorization_endpoint: string; token_endpoint: string } | null;
  scopes_supported: string[]; sign_in_host: string | null; sign_in_warning?: string; methods: DetectMethod[];
  suggested_method: AuthMethod;
}

export interface AuditItem {
  id: number; at: string; user_id: string; server_id: string; server_slug: string; tool: string;
  outcome: string; latency_ms: number; protocol_version: string | null; error: string | null;
}

export interface AuthChoice {
  method: AuthMethod; scopes?: string[] | null; client?: "public" | "confidential"; client_id?: string;
  client_secret?: string; redirect_uri?: string; header?: string; scheme?: string | null; fields?: KeyField[];
}
