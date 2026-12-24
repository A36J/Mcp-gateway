// Regex guardrail profiles: patterns (prebuilt or custom RE2) and blocked
// keywords, each with an action. Rules (the configuration page) decide
// which requests a profile runs on.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { gwApi } from "@enterprise/lib/gwApi";
import { Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import CustomGuardrailsSection from "./customGuardrailsSection";

export interface RegexPattern {
	pattern?: string;
	prebuilt?: string;
	description?: string;
	entity_type?: string;
	action?: string;
	redaction_strategy?: string;
	redaction_mode?: string;
	allowed_values?: string[];
}
export interface RegexKeyword {
	keyword: string;
	match?: string;
	case_sensitive?: boolean;
	action?: string;
	description?: string;
}
export interface RegexProfile {
	id: number;
	name: string;
	enabled: boolean;
	patterns: RegexPattern[];
	keywords?: RegexKeyword[];
	sampling_rate?: number;
	timeout?: number;
	updated_at?: string;
}
interface CatalogueEntry {
	name: string;
	display_name: string;
	category: string;
	description: string;
}
interface Detection {
	entity_type: string;
	start: number;
	end: number;
	action: string;
}

const ACTIONS = ["detect_only", "redact", "block"];
const actionLabel = (a: string) => (a === "detect_only" ? "detect" : a);
const STRATEGIES = ["replace", "mask", "hash"];
const MODES = [
	["runtime", "Rewrite the request"],
	["runtime_reversible", "Rewrite, keep a revealable mapping"],
	["logs_only", "Redact in logs only"],
];

interface Draft {
	id?: number;
	name: string;
	enabled: boolean;
	patterns: RegexPattern[];
	keywords: RegexKeyword[];
	// Config fields this form doesn't edit (sampling rate, timeout), sent
	// back unchanged.
	rest?: Record<string, unknown>;
}

const emptyDraft = (): Draft => ({ name: "", enabled: true, patterns: [{ prebuilt: "email", action: "redact" }], keywords: [] });

function actionBadge(a?: string) {
	const action = actionLabel(a || "detect_only");
	return (
		<Badge variant={action === "block" ? "destructive" : action === "redact" ? "default" : "secondary"} className="font-normal">
			{action}
		</Badge>
	);
}

export default function GuardrailsProviderView() {
	const canView = useRbac(RbacResource.GuardrailsProviders, RbacOperation.View);
	const canCreate = useRbac(RbacResource.GuardrailsProviders, RbacOperation.Create);
	const canUpdate = useRbac(RbacResource.GuardrailsProviders, RbacOperation.Update);
	const canDelete = useRbac(RbacResource.GuardrailsProviders, RbacOperation.Delete);
	const [profiles, setProfiles] = useState<RegexProfile[]>([]);
	const [catalogue, setCatalogue] = useState<CatalogueEntry[]>([]);
	const [loading, setLoading] = useState(true);
	const [draft, setDraft] = useState<Draft | null>(null);
	const [saving, setSaving] = useState(false);
	const [sample, setSample] = useState("");
	const [result, setResult] = useState<{ detections: Detection[]; redacted_text: string } | null>(null);

	const load = useCallback(() => {
		setLoading(true);
		gwApi<RegexProfile[]>("GET", "/guardrails/regex")
			.then((p) => setProfiles(p ?? []))
			.catch((e) => toast.error(e.message))
			.finally(() => setLoading(false));
	}, []);
	useEffect(() => {
		if (!canView) return;
		load();
		gwApi<{ patterns: CatalogueEntry[] }>("GET", "/guardrails/regex/catalogue")
			.then((c) => setCatalogue(c?.patterns ?? []))
			.catch(() => setCatalogue([]));
	}, [canView, load]);

	if (!canView) {
		return <div className="text-muted-foreground p-8 text-sm">You don't have permission to view guardrail profiles.</div>;
	}

	const config = (d: Draft) => ({ ...(d.rest ?? {}), patterns: d.patterns, keywords: d.keywords.filter((k) => k.keyword.trim() !== "") });

	const save = async () => {
		if (!draft) return;
		setSaving(true);
		try {
			const body = { id: draft.id, name: draft.name, enabled: draft.enabled, config: config(draft) };
			await gwApi(draft.id ? "PUT" : "POST", "/guardrails/regex", body);
			toast.success(draft.id ? "Profile saved" : "Profile created");
			setDraft(null);
			load();
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			setSaving(false);
		}
	};

	const remove = async (p: RegexProfile) => {
		if (!window.confirm(`Delete the profile "${p.name}"? Rules using it stop running it.`)) return;
		try {
			await gwApi("DELETE", "/guardrails/regex", { id: p.id });
			toast.success("Profile deleted");
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const test = async () => {
		if (!draft) return;
		try {
			setResult(await gwApi("POST", "/guardrails/regex/test", { config: config(draft), text: sample }));
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const setPattern = (i: number, p: Partial<RegexPattern>) =>
		setDraft((d) => d && { ...d, patterns: d.patterns.map((x, j) => (j === i ? { ...x, ...p } : x)) });
	const setKeyword = (i: number, k: Partial<RegexKeyword>) =>
		setDraft((d) => d && { ...d, keywords: d.keywords.map((x, j) => (j === i ? { ...x, ...k } : x)) });

	return (
		<div className="space-y-8">
			<div className="space-y-4" data-testid="guardrail-profiles">
				<div className="flex items-center justify-between">
					<div>
						<h1 className="text-lg font-semibold">Guardrail profiles</h1>
						<p className="text-muted-foreground text-sm">
							Regex patterns and blocked keywords. Matches are detected, redacted or blocked. For checks in your own code, see Custom below.
						</p>
					</div>
					{canCreate && (
						<Button
							size="sm"
							onClick={() => {
								setDraft(emptyDraft());
								setResult(null);
							}}
							data-testid="new-guardrail-profile"
						>
							<Plus className="h-4 w-4" /> New profile
						</Button>
					)}
				</div>
				<Table>
					<TableHeader>
						<TableRow>
							<TableHead>Name</TableHead>
							<TableHead>Patterns</TableHead>
							<TableHead>Keywords</TableHead>
							<TableHead>Status</TableHead>
							<TableHead className="w-20" />
						</TableRow>
					</TableHeader>
					<TableBody>
						{loading && profiles.length === 0 ? (
							<TableRow>
								<TableCell colSpan={5} className="text-muted-foreground text-center text-sm">
									Loading…
								</TableCell>
							</TableRow>
						) : profiles.length === 0 ? (
							<TableRow>
								<TableCell colSpan={5} className="text-muted-foreground text-center text-sm">
									No profiles yet.
								</TableCell>
							</TableRow>
						) : (
							profiles.map((p) => (
								<TableRow
									key={p.id}
									className="cursor-pointer"
									onClick={() => {
										setDraft({
											id: p.id,
											name: p.name,
											enabled: p.enabled,
											patterns: p.patterns ?? [],
											keywords: p.keywords ?? [],
											rest: { sampling_rate: p.sampling_rate, timeout: p.timeout },
										});
										setResult(null);
									}}
								>
									<TableCell className="font-medium">{p.name}</TableCell>
									<TableCell className="text-sm">
										<div className="flex flex-wrap gap-1">
											{(p.patterns ?? []).slice(0, 4).map((x, i) => (
												<Badge key={i} variant="outline" className="font-normal">
													{x.prebuilt || x.entity_type || "custom"} · {actionLabel(x.action || "detect_only")}
												</Badge>
											))}
											{(p.patterns ?? []).length > 4 && <span className="text-muted-foreground text-xs">+{p.patterns.length - 4}</span>}
										</div>
									</TableCell>
									<TableCell className="text-sm">{(p.keywords ?? []).length}</TableCell>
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
						<SheetHeader>
							<div className="flex flex-col gap-1">
								<SheetTitle>{draft?.id ? "Edit profile" : "New profile"}</SheetTitle>
								<SheetDescription>Patterns use RE2 syntax (no look-around or back-references).</SheetDescription>
							</div>
						</SheetHeader>
						{draft && (
							<div className="space-y-5 px-4 pb-6">
								<div className="flex items-end gap-3">
									<div className="flex-1 space-y-1">
										<label className="text-sm font-medium" htmlFor="gp-name">
											Name
										</label>
										<Input id="gp-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
									</div>
									<label className="flex items-center gap-2 pb-2 text-sm">
										<Checkbox checked={draft.enabled} onCheckedChange={(v) => setDraft({ ...draft, enabled: v === true })} /> Enabled
									</label>
								</div>

								<div className="space-y-2">
									<div className="flex items-center justify-between">
										<h3 className="text-sm font-medium">Patterns</h3>
										<Button
											variant="outline"
											size="sm"
											onClick={() =>
												setDraft({ ...draft, patterns: [...draft.patterns, { pattern: "", action: "detect_only", entity_type: "CUSTOM" }] })
											}
										>
											<Plus className="h-4 w-4" /> Add pattern
										</Button>
									</div>
									{draft.patterns.map((p, i) => (
										<div key={i} className="space-y-2 rounded-md border p-3" data-testid="pattern-row">
											<div className="flex gap-2">
												<Select
													value={p.prebuilt ? p.prebuilt : "__custom"}
													onValueChange={(v) =>
														setPattern(
															i,
															v === "__custom" ? { prebuilt: undefined, pattern: p.pattern ?? "" } : { prebuilt: v, pattern: undefined },
														)
													}
												>
													<SelectTrigger className="w-56">
														<SelectValue />
													</SelectTrigger>
													<SelectContent>
														<SelectItem value="__custom">Custom pattern</SelectItem>
														{catalogue.map((c) => (
															<SelectItem key={c.name} value={c.name}>
																{c.display_name}
															</SelectItem>
														))}
													</SelectContent>
												</Select>
												<Select value={p.action || "detect_only"} onValueChange={(v) => setPattern(i, { action: v })}>
													<SelectTrigger className="w-28">
														<SelectValue />
													</SelectTrigger>
													<SelectContent>
														{ACTIONS.map((a) => (
															<SelectItem key={a} value={a}>
																{actionLabel(a)}
															</SelectItem>
														))}
													</SelectContent>
												</Select>
												<Button
													variant="ghost"
													size="icon"
													aria-label="Remove pattern"
													onClick={() => setDraft({ ...draft, patterns: draft.patterns.filter((_, j) => j !== i) })}
												>
													<Trash2 className="h-4 w-4" />
												</Button>
											</div>
											{!p.prebuilt && (
												<div className="flex gap-2">
													<Input
														className="font-mono text-xs"
														placeholder="Regular expression"
														value={p.pattern ?? ""}
														onChange={(e) => setPattern(i, { pattern: e.target.value })}
													/>
													<Input
														className="w-36"
														placeholder="Entity type"
														value={p.entity_type ?? ""}
														onChange={(e) => setPattern(i, { entity_type: e.target.value })}
													/>
												</div>
											)}
											<Input
												placeholder="Description (shown in block messages)"
												value={p.description ?? ""}
												onChange={(e) => setPattern(i, { description: e.target.value })}
											/>
											{p.action === "redact" && (
												<div className="flex gap-2">
													<Select value={p.redaction_mode || "runtime"} onValueChange={(v) => setPattern(i, { redaction_mode: v })}>
														<SelectTrigger className="flex-1">
															<SelectValue />
														</SelectTrigger>
														<SelectContent>
															{MODES.map(([v, label]) => (
																<SelectItem key={v} value={v}>
																	{label}
																</SelectItem>
															))}
														</SelectContent>
													</Select>
													{p.redaction_mode !== "runtime_reversible" && (
														<Select
															value={p.redaction_strategy || "replace"}
															onValueChange={(v) => setPattern(i, { redaction_strategy: v })}
														>
															<SelectTrigger className="w-32">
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
													)}
												</div>
											)}
											<Input
												placeholder="Allowed values, comma separated (never flagged)"
												value={(p.allowed_values ?? []).join(", ")}
												onChange={(e) =>
													setPattern(i, {
														allowed_values: e.target.value
															.split(",")
															.map((s) => s.trim())
															.filter(Boolean),
													})
												}
											/>
										</div>
									))}
								</div>

								<div className="space-y-2">
									<div className="flex items-center justify-between">
										<h3 className="text-sm font-medium">Blocked keywords</h3>
										<Button
											variant="outline"
											size="sm"
											onClick={() => setDraft({ ...draft, keywords: [...draft.keywords, { keyword: "", action: "block" }] })}
										>
											<Plus className="h-4 w-4" /> Add keyword
										</Button>
									</div>
									{draft.keywords.map((k, i) => (
										<div key={i} className="flex items-center gap-2">
											<Input placeholder="Word or phrase" value={k.keyword} onChange={(e) => setKeyword(i, { keyword: e.target.value })} />
											<Select value={k.action || "block"} onValueChange={(v) => setKeyword(i, { action: v })}>
												<SelectTrigger className="w-28">
													<SelectValue />
												</SelectTrigger>
												<SelectContent>
													{ACTIONS.map((a) => (
														<SelectItem key={a} value={a}>
															{actionLabel(a)}
														</SelectItem>
													))}
												</SelectContent>
											</Select>
											<Button
												variant="ghost"
												size="icon"
												aria-label="Remove keyword"
												onClick={() => setDraft({ ...draft, keywords: draft.keywords.filter((_, j) => j !== i) })}
											>
												<Trash2 className="h-4 w-4" />
											</Button>
										</div>
									))}
								</div>

								<div className="space-y-2 rounded-md border p-3">
									<h3 className="text-sm font-medium">Try it</h3>
									<Textarea rows={3} placeholder="Sample text" value={sample} onChange={(e) => setSample(e.target.value)} />
									<Button variant="outline" size="sm" onClick={test} disabled={!sample}>
										Test
									</Button>
									{result && (
										<div className="space-y-2 text-sm" data-testid="regex-test-result">
											<div className="flex flex-wrap gap-1">
												{result.detections.length === 0 ? (
													<span className="text-muted-foreground">No matches.</span>
												) : (
													result.detections.map((d, i) => (
														<span key={i} className="flex items-center gap-1">
															<Badge variant="outline" className="font-normal">
																{d.entity_type}
															</Badge>
															{actionBadge(d.action)}
														</span>
													))
												)}
											</div>
											{result.redacted_text !== sample && (
												<pre className="bg-muted rounded p-2 text-xs whitespace-pre-wrap">{result.redacted_text}</pre>
											)}
										</div>
									)}
								</div>

								{(draft.id ? canUpdate : canCreate) && (
									<div className="flex justify-end gap-2">
										<Button variant="outline" onClick={() => setDraft(null)}>
											Cancel
										</Button>
										<Button onClick={save} disabled={saving || !draft.name.trim()} data-testid="save-guardrail-profile">
											{saving ? "Saving…" : "Save"}
										</Button>
									</div>
								)}
							</div>
						)}
					</SheetContent>
				</Sheet>
			</div>
			<CustomGuardrailsSection canCreate={canCreate} canUpdate={canUpdate} canDelete={canDelete} />
		</div>
	);
}