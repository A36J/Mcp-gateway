// Custom (code) guardrails: profiles that ask an HTTP service of the
// operator's for a verdict on each conversation. Secrets are write-only:
// the server returns "<redacted>", which keeps the stored value when sent
// back.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { gwApi } from "@enterprise/lib/gwApi";
import { Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

export interface CustomConfig {
	url: string;
	params?: Record<string, unknown>;
	secret_params?: Record<string, string>;
	auth?: { header: string; value: string };
	signing_secret?: string;
	capabilities: string[];
	include_media?: boolean;
	include_reasoning?: boolean;
	stream_eval_chars?: number;
	redaction_strategy?: string;
	redaction_mode?: string;
	timeout?: number;
}
export interface CustomProfile extends CustomConfig {
	id: number;
	name: string;
	enabled: boolean;
}
interface Draft {
	id?: number;
	name: string;
	enabled: boolean;
	url: string;
	signingSecret: string;
	authHeader: string;
	authValue: string;
	params: string;
	secrets: { name: string; value: string }[];
	capabilities: string[];
	includeMedia: boolean;
	includeReasoning: boolean;
	streamEvalChars: number;
	strategy: string;
	mode: string;
	timeout: number;
}
interface Verdict {
	action: string;
	reason?: string;
	entity_types?: string[];
	spans?: { path: string; start: number; end: number; entity_type: string; action: string }[];
	replacements?: { path: string; text: string }[];
}
interface TestResult {
	ok: boolean;
	error?: string;
	verdict?: Verdict;
	latency_ms: number;
}

const CAPABILITIES = [
	["block", "Block"],
	["redact", "Redact parts of the text"],
	["transform", "Rewrite whole messages"],
];
const STRATEGIES = ["replace", "mask", "hash"];
const MODES = [
	["runtime", "Rewrite the request"],
	["runtime_reversible", "Rewrite, keep a revealable mapping"],
	["logs_only", "Redact in logs only"],
];

const emptyDraft = (): Draft => ({
	name: "",
	enabled: true,
	url: "",
	signingSecret: "",
	authHeader: "",
	authValue: "",
	params: "",
	secrets: [],
	capabilities: ["block"],
	includeMedia: false,
	includeReasoning: false,
	streamEvalChars: 512,
	strategy: "replace",
	mode: "runtime",
	timeout: 5,
});

const toDraft = (p: CustomProfile): Draft => ({
	id: p.id,
	name: p.name,
	enabled: p.enabled,
	url: p.url,
	signingSecret: p.signing_secret ?? "",
	authHeader: p.auth?.header ?? "",
	authValue: p.auth?.value ?? "",
	params: p.params && Object.keys(p.params).length > 0 ? JSON.stringify(p.params, null, 2) : "",
	secrets: Object.entries(p.secret_params ?? {}).map(([name, value]) => ({ name, value })),
	capabilities: p.capabilities ?? [],
	includeMedia: p.include_media ?? false,
	includeReasoning: p.include_reasoning ?? false,
	streamEvalChars: p.stream_eval_chars ?? 512,
	strategy: p.redaction_strategy ?? "replace",
	mode: p.redaction_mode ?? "runtime",
	timeout: p.timeout ?? 5,
});

// toConfig throws when the params aren't a JSON object.
function toConfig(d: Draft): CustomConfig {
	let params: Record<string, unknown> | undefined;
	if (d.params.trim()) {
		let v: unknown;
		try {
			v = JSON.parse(d.params);
		} catch {
			throw new Error("Parameters must be a JSON object");
		}
		if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("Parameters must be a JSON object");
		params = v as Record<string, unknown>;
	}
	const secrets = d.secrets.filter((s) => s.name.trim() !== "");
	return {
		url: d.url.trim(),
		params,
		secret_params: secrets.length > 0 ? Object.fromEntries(secrets.map((s) => [s.name.trim(), s.value])) : undefined,
		auth: d.authHeader.trim() ? { header: d.authHeader.trim(), value: d.authValue } : undefined,
		signing_secret: d.signingSecret || undefined,
		capabilities: d.capabilities,
		include_media: d.includeMedia,
		include_reasoning: d.includeReasoning,
		stream_eval_chars: d.streamEvalChars,
		redaction_strategy: d.strategy,
		redaction_mode: d.mode,
		timeout: d.timeout,
	};
}

export default function CustomGuardrailsSection({
	canCreate,
	canUpdate,
	canDelete,
}: {
	canCreate: boolean;
	canUpdate: boolean;
	canDelete: boolean;
}) {
	const [profiles, setProfiles] = useState<CustomProfile[]>([]);
	const [loading, setLoading] = useState(true);
	const [draft, setDraft] = useState<Draft | null>(null);
	const [saving, setSaving] = useState(false);
	const [testing, setTesting] = useState(false);
	const [sample, setSample] = useState({ phase: "input", text: "" });
	const [result, setResult] = useState<TestResult | null>(null);

	const load = useCallback(() => {
		setLoading(true);
		gwApi<CustomProfile[]>("GET", "/guardrails/webhook")
			.then((p) => setProfiles(p ?? []))
			.catch((e) => toast.error(e.message))
			.finally(() => setLoading(false));
	}, []);
	useEffect(() => load(), [load]);

	const open = (d: Draft) => {
		setDraft(d);
		setResult(null);
	};

	const save = async () => {
		if (!draft) return;
		setSaving(true);
		try {
			await gwApi(draft.id ? "PUT" : "POST", "/guardrails/webhook", {
				id: draft.id,
				name: draft.name,
				enabled: draft.enabled,
				config: toConfig(draft),
			});
			toast.success(draft.id ? "Guardrail saved" : "Guardrail created");
			setDraft(null);
			load();
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			setSaving(false);
		}
	};

	const remove = async (p: CustomProfile) => {
		if (!window.confirm(`Delete the custom guardrail "${p.name}"?`)) return;
		try {
			await gwApi("DELETE", "/guardrails/webhook", { id: p.id });
			toast.success("Guardrail deleted");
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const test = async () => {
		if (!draft) return;
		setTesting(true);
		setResult(null);
		try {
			setResult(await gwApi<TestResult>("POST", "/guardrails/webhook/test", { id: draft.id, config: toConfig(draft), ...sample }));
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			setTesting(false);
		}
	};

	const set = (d: Partial<Draft>) => setDraft((cur) => cur && { ...cur, ...d });
	const setSecret = (i: number, s: Partial<{ name: string; value: string }>) =>
		setDraft((d) => d && { ...d, secrets: d.secrets.map((x, j) => (j === i ? { ...x, ...s } : x)) });

	return (
		<div className="space-y-4" data-testid="custom-guardrails">
			<div className="flex items-center justify-between">
				<div>
					<h2 className="text-base font-semibold">Custom (code)</h2>
					<p className="text-muted-foreground text-sm">
						Your own HTTP service decides. It receives the whole conversation in one format, whichever provider the request goes to.
					</p>
				</div>
				{canCreate && (
					<Button size="sm" onClick={() => open(emptyDraft())} data-testid="new-custom-guardrail">
						<Plus className="h-4 w-4" /> New custom guardrail
					</Button>
				)}
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Name</TableHead>
						<TableHead>Service</TableHead>
						<TableHead>Can</TableHead>
						<TableHead>Timeout</TableHead>
						<TableHead>Status</TableHead>
						<TableHead className="w-20" />
					</TableRow>
				</TableHeader>
				<TableBody>
					{profiles.length === 0 ? (
						<TableRow>
							<TableCell colSpan={6} className="text-muted-foreground text-center text-sm">
								{loading ? "Loading…" : "No custom guardrails yet."}
							</TableCell>
						</TableRow>
					) : (
						profiles.map((p) => (
							<TableRow key={p.id} className="cursor-pointer" onClick={() => open(toDraft(p))}>
								<TableCell className="font-medium">{p.name}</TableCell>
								<TableCell className="font-mono text-xs">{p.url === "<redacted>" ? "stored URL" : p.url}</TableCell>
								<TableCell>
									<div className="flex flex-wrap gap-1">
										{(p.capabilities.length > 0 ? p.capabilities : ["detect only"]).map((c) => (
											<Badge key={c} variant="outline" className="font-normal">
												{c}
											</Badge>
										))}
									</div>
								</TableCell>
								<TableCell className="text-sm">{p.timeout ?? 5}s</TableCell>
								<TableCell>
									<Badge variant={p.enabled ? "default" : "secondary"}>{p.enabled ? "Enabled" : "Disabled"}</Badge>
								</TableCell>
								<TableCell onClick={(e) => e.stopPropagation()}>
									{canDelete && (
										<Button variant="ghost" size="icon" aria-label={`Delete ${p.name}`} onClick={() => remove(p)}>
											<Trash2 className="h-4 w-4" />
										</Button>
									)}
								</TableCell>
							</TableRow>
						))
					)}
				</TableBody>
			</Table>

			<Sheet open={draft !== null} onOpenChange={(o) => !o && setDraft(null)}>
				<SheetContent className="w-full overflow-y-auto sm:max-w-2xl">
					<SheetHeader className="flex-col items-start">
						<div className="flex flex-col gap-1">
							<SheetTitle>{draft?.id ? "Edit custom guardrail" : "New custom guardrail"}</SheetTitle>
							<SheetDescription>
								The service's host must be listed in GATEWAY_GUARDRAIL_WEBHOOK_HOSTS. Secret fields take a value or env.GUARDRAIL_NAME, read
								from the gateway's environment.
							</SheetDescription>
						</div>
					</SheetHeader>
					{draft && (
						<div className="space-y-5 px-4 pb-6">
							<div className="flex items-end gap-3">
								<div className="flex-1 space-y-1">
									<label className="text-sm font-medium" htmlFor="cg-name">
										Name
									</label>
									<Input id="cg-name" value={draft.name} onChange={(e) => set({ name: e.target.value })} />
								</div>
								<label className="flex items-center gap-2 pb-2 text-sm">
									<Checkbox checked={draft.enabled} onCheckedChange={(v) => set({ enabled: v === true })} /> Enabled
								</label>
							</div>
							<div className="space-y-1">
								<label className="text-sm font-medium" htmlFor="cg-url">
									Service URL
								</label>
								<Input
									id="cg-url"
									className="font-mono text-xs"
									placeholder="http://guardrail:8080/check or env.GUARDRAIL_URL"
									value={draft.url}
									onChange={(e) => set({ url: e.target.value })}
								/>
								{draft.url === "<redacted>" && (
									<p className="text-muted-foreground text-xs">Stored. Changing it means entering the secrets below again.</p>
								)}
							</div>

							<div className="space-y-2">
								<h3 className="text-sm font-medium">What it may do</h3>
								<div className="flex flex-wrap gap-4">
									{CAPABILITIES.map(([id, label]) => (
										<label key={id} className="flex items-center gap-2 text-sm">
											<Checkbox
												checked={draft.capabilities.includes(id)}
												onCheckedChange={(v) =>
													set({ capabilities: v === true ? [...draft.capabilities, id] : draft.capabilities.filter((c) => c !== id) })
												}
											/>
											{label}
										</label>
									))}
								</div>
								<p className="text-muted-foreground text-xs">
									Streamed answers are held back until the check finishes if it can block or rewrite, and released in pieces if it can only
									redact.
								</p>
							</div>

							{draft.capabilities.includes("redact") && (
								<div className="grid grid-cols-3 gap-3">
									<div className="space-y-1">
										<span className="text-sm font-medium">Redact with</span>
										<Select value={draft.strategy} onValueChange={(v) => set({ strategy: v })}>
											<SelectTrigger>
												<SelectValue />
											</SelectTrigger>
											<SelectContent>
												{STRATEGIES.map((s) => (
													<SelectItem key={s} value={s}>
														{s}
													</SelectItem>
												))}
											</SelectContent>
										</Select>
									</div>
									<div className="space-y-1">
										<span className="text-sm font-medium">Where</span>
										<Select value={draft.mode} onValueChange={(v) => set({ mode: v })}>
											<SelectTrigger>
												<SelectValue />
											</SelectTrigger>
											<SelectContent>
												{MODES.map(([id, label]) => (
													<SelectItem key={id} value={id}>
														{label}
													</SelectItem>
												))}
											</SelectContent>
										</Select>
									</div>
									<div className="space-y-1">
										<label className="text-sm font-medium" htmlFor="cg-every">
											Check streams every
										</label>
										<Input
											id="cg-every"
											type="number"
											min={1}
											value={draft.streamEvalChars}
											onChange={(e) => set({ streamEvalChars: Number(e.target.value) })}
										/>
									</div>
								</div>
							)}

							<div className="grid grid-cols-2 gap-3">
								<div className="space-y-1">
									<label className="text-sm font-medium" htmlFor="cg-signing">
										Signing secret
									</label>
									<Input
										id="cg-signing"
										autoComplete="off"
										placeholder="env.GUARDRAIL_SIGNING_SECRET"
										value={draft.signingSecret}
										onChange={(e) => set({ signingSecret: e.target.value })}
									/>
								</div>
								<div className="space-y-1">
									<label className="text-sm font-medium" htmlFor="cg-timeout">
										Timeout (seconds)
									</label>
									<Input
										id="cg-timeout"
										type="number"
										min={1}
										max={60}
										value={draft.timeout}
										onChange={(e) => set({ timeout: Number(e.target.value) })}
									/>
								</div>
								<div className="space-y-1">
									<label className="text-sm font-medium" htmlFor="cg-auth-header">
										Auth header
									</label>
									<Input
										id="cg-auth-header"
										placeholder="Authorization"
										value={draft.authHeader}
										onChange={(e) => set({ authHeader: e.target.value })}
									/>
								</div>
								<div className="space-y-1">
									<label className="text-sm font-medium" htmlFor="cg-auth-value">
										Auth value
									</label>
									<Input
										id="cg-auth-value"
										autoComplete="off"
										placeholder="env.GUARDRAIL_TOKEN"
										value={draft.authValue}
										onChange={(e) => set({ authValue: e.target.value })}
									/>
								</div>
							</div>

							<div className="space-y-1">
								<label className="text-sm font-medium" htmlFor="cg-params">
									Parameters (JSON, sent with every call)
								</label>
								<Textarea
									id="cg-params"
									rows={3}
									className="font-mono text-xs"
									placeholder='{"blocked_topics": ["…"]}'
									value={draft.params}
									onChange={(e) => set({ params: e.target.value })}
								/>
							</div>
							<div className="space-y-2">
								<div className="flex items-center justify-between">
									<h3 className="text-sm font-medium">Secret parameters</h3>
									<Button variant="outline" size="sm" onClick={() => set({ secrets: [...draft.secrets, { name: "", value: "" }] })}>
										<Plus className="h-4 w-4" /> Add
									</Button>
								</div>
								{draft.secrets.map((s, i) => (
									<div key={i} className="flex gap-2">
										<Input
											className="w-48"
											placeholder="Name"
											aria-label="Secret parameter name"
											value={s.name}
											onChange={(e) => setSecret(i, { name: e.target.value })}
										/>
										<Input
											autoComplete="off"
											placeholder="env.GUARDRAIL_NAME or a value"
											aria-label="Secret parameter value"
											value={s.value}
											onChange={(e) => setSecret(i, { value: e.target.value })}
										/>
										<Button
											variant="ghost"
											size="icon"
											aria-label="Remove secret parameter"
											onClick={() => set({ secrets: draft.secrets.filter((_, j) => j !== i) })}
										>
											<Trash2 className="h-4 w-4" />
										</Button>
									</div>
								))}
							</div>
							<div className="flex flex-wrap gap-4">
								<label className="flex items-center gap-2 text-sm">
									<Checkbox checked={draft.includeMedia} onCheckedChange={(v) => set({ includeMedia: v === true })} /> Send images and files
								</label>
								<label className="flex items-center gap-2 text-sm">
									<Checkbox checked={draft.includeReasoning} onCheckedChange={(v) => set({ includeReasoning: v === true })} /> Send model
									reasoning
								</label>
							</div>

							{canCreate && (
								<div className="space-y-2 rounded-md border p-3">
									<h3 className="text-sm font-medium">Try it</h3>
									<Select value={sample.phase} onValueChange={(v) => setSample({ ...sample, phase: v })}>
										<SelectTrigger className="w-48">
											<SelectValue />
										</SelectTrigger>
										<SelectContent>
											<SelectItem value="input">As a user message</SelectItem>
											<SelectItem value="output">As a model answer</SelectItem>
											<SelectItem value="mcp-output">As a tool result</SelectItem>
										</SelectContent>
									</Select>
									<Textarea
										rows={2}
										placeholder="Sample text"
										value={sample.text}
										onChange={(e) => setSample({ ...sample, text: e.target.value })}
									/>
									<Button
										variant="outline"
										size="sm"
										onClick={test}
										disabled={testing || !draft.url.trim()}
										data-testid="test-custom-guardrail"
									>
										{testing ? "Calling…" : "Test"}
									</Button>
									{result && (
										<div className="space-y-1 text-sm" data-testid="custom-test-result">
											{result.ok && result.verdict ? (
												<>
													<p>
														Verdict:{" "}
														<Badge variant={result.verdict.action === "block" ? "destructive" : "outline"}>{result.verdict.action}</Badge>
														<span className="text-muted-foreground ml-2 text-xs">{result.latency_ms} ms</span>
													</p>
													{result.verdict.reason && <p className="text-muted-foreground">{result.verdict.reason}</p>}
													{(result.verdict.spans ?? []).map((s, i) => (
														<p key={i} className="text-muted-foreground text-xs">
															{s.action} {s.entity_type} at {s.start}–{s.end}
														</p>
													))}
													{(result.verdict.replacements ?? []).map((r) => (
														<pre key={r.path} className="bg-muted rounded p-2 text-xs whitespace-pre-wrap">
															{r.text}
														</pre>
													))}
												</>
											) : (
												<p className="text-destructive">{result.error}</p>
											)}
										</div>
									)}
								</div>
							)}

							{(draft.id ? canUpdate : canCreate) && (
								<div className="flex justify-end gap-2">
									<Button variant="outline" onClick={() => setDraft(null)}>
										Cancel
									</Button>
									<Button onClick={save} disabled={saving || !draft.name.trim() || !draft.url.trim()} data-testid="save-custom-guardrail">
										{saving ? "Saving…" : "Save"}
									</Button>
								</div>
							)}
						</div>
					)}
				</SheetContent>
			</Sheet>
		</div>
	);
}