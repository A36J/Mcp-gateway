// Guardrail rules: which requests (a CEL condition over the request's
// metadata) run which profiles, on input, output or both.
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
import { Link } from "@tanstack/react-router";
import { Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

// A profile a rule can run, whatever its provider.
interface ProfileChoice {
	ref: string;
	name: string;
	enabled: boolean;
	custom: boolean;
}

interface Rule {
	id?: number;
	name: string;
	description: string;
	enabled: boolean;
	target: string;
	celExpression: string;
	applyTo: string;
	samplingRate: number;
	outputMode: string;
	profileExecutionMode: string;
	failClosed: boolean;
	selectedGuardrailProfiles: string[];
	updatedAt?: string;
}
interface TestResult {
	matched: boolean;
	celError?: string;
	verdict: string | { [k: string]: string };
	detections: { entity_type: string; action: string }[];
	redacted?: string;
	reason?: string;
	error?: string;
}

const emptyRule = (): Rule => ({
	name: "",
	description: "",
	enabled: true,
	target: "llm",
	celExpression: "true",
	applyTo: "both",
	samplingRate: 100,
	outputMode: "enforce",
	profileExecutionMode: "independent",
	failClosed: false,
	selectedGuardrailProfiles: [],
});

const VARS: Record<string, string> = {
	llm: "model, provider, params, service_tier, virtual_key, user, role, team, teams, business_units, customer, headers",
	mcp: "mcp_client, mcp_tool, mcp_arguments, virtual_key, user, role, team, teams, business_units, customer, headers",
};

export default function GuardrailsConfigurationView() {
	// GuardrailsConfig is the older name of the same permission.
	const viewRules = useRbac(RbacResource.GuardrailRules, RbacOperation.View);
	const viewConfig = useRbac(RbacResource.GuardrailsConfig, RbacOperation.View);
	const createRules = useRbac(RbacResource.GuardrailRules, RbacOperation.Create);
	const createConfig = useRbac(RbacResource.GuardrailsConfig, RbacOperation.Create);
	const updateRules = useRbac(RbacResource.GuardrailRules, RbacOperation.Update);
	const updateConfig = useRbac(RbacResource.GuardrailsConfig, RbacOperation.Update);
	const deleteRules = useRbac(RbacResource.GuardrailRules, RbacOperation.Delete);
	const deleteConfig = useRbac(RbacResource.GuardrailsConfig, RbacOperation.Delete);
	const canView = viewRules || viewConfig;
	const canCreate = createRules || createConfig;
	const canUpdate = updateRules || updateConfig;
	const canDelete = deleteRules || deleteConfig;
	const [rules, setRules] = useState<Rule[]>([]);
	const [profiles, setProfiles] = useState<ProfileChoice[]>([]);
	const [loading, setLoading] = useState(true);
	const [draft, setDraft] = useState<Rule | null>(null);
	const [saving, setSaving] = useState(false);
	const [sample, setSample] = useState({ text: "", phase: "input", metadata: '{"model": "gpt-4o"}' });
	const [result, setResult] = useState<TestResult | null>(null);

	const load = useCallback(() => {
		setLoading(true);
		gwApi<{ rules: Rule[] }>("GET", "/guardrails/rules?limit=500")
			.then((r) => setRules(r?.rules ?? []))
			.catch((e) => toast.error(e.message))
			.finally(() => setLoading(false));
		gwApi<{ name: string; configs: { id: number; name: string; enabled: boolean }[] }[]>("GET", "/guardrails")
			.then((ps) =>
				setProfiles(
					(ps ?? []).flatMap((p) =>
						p.configs.map((c) => ({ ref: `${p.name}:${c.id}`, name: c.name, enabled: c.enabled, custom: p.name === "webhook" })),
					),
				),
			)
			.catch(() => setProfiles([]));
	}, []);
	useEffect(() => {
		if (canView) load();
	}, [canView, load]);

	if (!canView) {
		return <div className="text-muted-foreground p-8 text-sm">You don't have permission to view guardrail rules.</div>;
	}

	const profileName = (ref: string) => profiles.find((p) => p.ref === ref)?.name ?? ref;

	const save = async () => {
		if (!draft) return;
		setSaving(true);
		try {
			await gwApi(draft.id ? "PUT" : "POST", draft.id ? `/guardrails/rules/${draft.id}` : "/guardrails/rules", draft);
			toast.success(draft.id ? "Rule saved" : "Rule created");
			setDraft(null);
			load();
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			setSaving(false);
		}
	};

	const toggle = async (r: Rule) => {
		try {
			await gwApi("PUT", `/guardrails/rules/${r.id}`, { ...r, enabled: !r.enabled });
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const remove = async (r: Rule) => {
		if (!window.confirm(`Delete the rule "${r.name}"?`)) return;
		try {
			await gwApi("DELETE", `/guardrails/rules/${r.id}`);
			toast.success("Rule deleted");
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const test = async () => {
		if (!draft) return;
		let metadata: Record<string, unknown> = {};
		try {
			metadata = sample.metadata.trim() ? JSON.parse(sample.metadata) : {};
		} catch {
			toast.error("Metadata must be a JSON object");
			return;
		}
		try {
			setResult(
				await gwApi("POST", "/guardrails/rules/test", {
					rule: draft,
					sample: { target: draft.target, phase: sample.phase, metadata, text: sample.text },
				}),
			);
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const toggleProfile = (ref: string) =>
		setDraft(
			(d) =>
				d && {
					...d,
					selectedGuardrailProfiles: d.selectedGuardrailProfiles.includes(ref)
						? d.selectedGuardrailProfiles.filter((x) => x !== ref)
						: [...d.selectedGuardrailProfiles, ref],
				},
		);

	return (
		<div className="space-y-4" data-testid="guardrail-rules">
			<div className="flex items-center justify-between">
				<div>
					<h1 className="text-lg font-semibold">Guardrail rules</h1>
					<p className="text-muted-foreground text-sm">
						Each rule runs its profiles on the requests its condition matches. Profiles are managed under{" "}
						<Link to="/workspace/guardrails/providers" className="underline">
							Providers
						</Link>
						.
					</p>
				</div>
				{canCreate && (
					<Button
						size="sm"
						onClick={() => {
							setDraft(emptyRule());
							setResult(null);
						}}
						data-testid="new-guardrail-rule"
					>
						<Plus className="h-4 w-4" /> New rule
					</Button>
				)}
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Name</TableHead>
						<TableHead>Target</TableHead>
						<TableHead>Applies to</TableHead>
						<TableHead>Condition</TableHead>
						<TableHead>Profiles</TableHead>
						<TableHead>Mode</TableHead>
						<TableHead>Enabled</TableHead>
						<TableHead className="w-16" />
					</TableRow>
				</TableHeader>
				<TableBody>
					{loading && rules.length === 0 ? (
						<TableRow>
							<TableCell colSpan={8} className="text-muted-foreground text-center text-sm">
								Loading…
							</TableCell>
						</TableRow>
					) : rules.length === 0 ? (
						<TableRow>
							<TableCell colSpan={8} className="text-muted-foreground text-center text-sm">
								No rules yet.
							</TableCell>
						</TableRow>
					) : (
						rules.map((r) => (
							<TableRow
								key={r.id}
								className="cursor-pointer"
								onClick={() => {
									setDraft({ ...emptyRule(), ...r });
									setResult(null);
								}}
							>
								<TableCell className="font-medium">{r.name}</TableCell>
								<TableCell>
									<Badge variant="outline" className="font-normal uppercase">
										{r.target}
									</Badge>
								</TableCell>
								<TableCell className="text-sm">{r.applyTo}</TableCell>
								<TableCell className="max-w-56 truncate font-mono text-xs">{r.celExpression}</TableCell>
								<TableCell className="text-sm">{r.selectedGuardrailProfiles.map(profileName).join(", ")}</TableCell>
								<TableCell>
									<Badge variant={r.outputMode === "monitor" ? "secondary" : "default"} className="font-normal">
										{r.outputMode === "monitor" ? "monitor" : "enforce"}
									</Badge>
									{r.samplingRate < 100 && <span className="text-muted-foreground ml-1 text-xs">{r.samplingRate}%</span>}
								</TableCell>
								<TableCell onClick={(e) => e.stopPropagation()}>
									<Checkbox aria-label={`Enable ${r.name}`} checked={r.enabled} disabled={!canUpdate} onCheckedChange={() => toggle(r)} />
								</TableCell>
								<TableCell onClick={(e) => e.stopPropagation()}>
									{canDelete && (
										<Button variant="ghost" size="icon" aria-label={`Delete ${r.name}`} onClick={() => remove(r)}>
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
							<SheetTitle>{draft?.id ? "Edit rule" : "New rule"}</SheetTitle>
							<SheetDescription>Message content is never part of the condition; profiles inspect it.</SheetDescription>
						</div>
					</SheetHeader>
					{draft && (
						<div className="space-y-4 px-4 pb-6">
							<div className="flex items-end gap-3">
								<div className="flex-1 space-y-1">
									<label className="text-sm font-medium" htmlFor="gr-name">
										Name
									</label>
									<Input id="gr-name" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
								</div>
								<label className="flex items-center gap-2 pb-2 text-sm">
									<Checkbox checked={draft.enabled} onCheckedChange={(v) => setDraft({ ...draft, enabled: v === true })} /> Enabled
								</label>
							</div>
							<Input
								placeholder="Description"
								value={draft.description}
								onChange={(e) => setDraft({ ...draft, description: e.target.value })}
							/>
							<div className="grid grid-cols-3 gap-3">
								<div className="space-y-1">
									<span className="text-sm font-medium">Target</span>
									<Select value={draft.target} onValueChange={(v) => setDraft({ ...draft, target: v })}>
										<SelectTrigger>
											<SelectValue />
										</SelectTrigger>
										<SelectContent>
											<SelectItem value="llm">LLM requests</SelectItem>
											<SelectItem value="mcp">MCP tool calls</SelectItem>
										</SelectContent>
									</Select>
								</div>
								<div className="space-y-1">
									<span className="text-sm font-medium">Applies to</span>
									<Select value={draft.applyTo} onValueChange={(v) => setDraft({ ...draft, applyTo: v })}>
										<SelectTrigger>
											<SelectValue />
										</SelectTrigger>
										<SelectContent>
											<SelectItem value="input">Input</SelectItem>
											<SelectItem value="output">Output</SelectItem>
											<SelectItem value="both">Both</SelectItem>
										</SelectContent>
									</Select>
								</div>
								<div className="space-y-1">
									<span className="text-sm font-medium">Output mode</span>
									<Select value={draft.outputMode || "enforce"} onValueChange={(v) => setDraft({ ...draft, outputMode: v })}>
										<SelectTrigger>
											<SelectValue />
										</SelectTrigger>
										<SelectContent>
											<SelectItem value="enforce">Enforce</SelectItem>
											<SelectItem value="monitor">Monitor (record only)</SelectItem>
										</SelectContent>
									</Select>
								</div>
							</div>
							<div className="space-y-1">
								<label className="text-sm font-medium" htmlFor="gr-cel">
									Condition (CEL)
								</label>
								<Textarea
									id="gr-cel"
									rows={2}
									className="font-mono text-xs"
									value={draft.celExpression}
									onChange={(e) => setDraft({ ...draft, celExpression: e.target.value })}
								/>
								<p className="text-muted-foreground text-xs">Variables: {VARS[draft.target] ?? VARS.llm}</p>
							</div>
							<div className="grid grid-cols-2 gap-3">
								<div className="space-y-1">
									<label className="text-sm font-medium" htmlFor="gr-sampling">
										Sampling rate (%)
									</label>
									<Input
										id="gr-sampling"
										type="number"
										min={0}
										max={100}
										value={draft.samplingRate}
										onChange={(e) => setDraft({ ...draft, samplingRate: Number(e.target.value) })}
									/>
								</div>
								<div className="space-y-1">
									<span className="text-sm font-medium">Profiles run</span>
									<Select
										value={draft.profileExecutionMode || "independent"}
										onValueChange={(v) => setDraft({ ...draft, profileExecutionMode: v })}
									>
										<SelectTrigger>
											<SelectValue />
										</SelectTrigger>
										<SelectContent>
											<SelectItem value="independent">Independently</SelectItem>
											<SelectItem value="chained">Chained (each sees earlier redactions)</SelectItem>
										</SelectContent>
									</Select>
								</div>
							</div>
							<label className="flex items-start gap-2 text-sm">
								<Checkbox
									className="mt-0.5"
									checked={draft.failClosed}
									onCheckedChange={(v) => setDraft({ ...draft, failClosed: v === true })}
								/>
								<span>
									Block when a check can't run
									<span className="text-muted-foreground block text-xs">
										Otherwise a request passes when a custom guardrail is down or too slow, or the condition can't be evaluated.
									</span>
								</span>
							</label>
							<div className="space-y-2">
								<span className="text-sm font-medium">Profiles</span>
								{profiles.length === 0 ? (
									<p className="text-muted-foreground text-sm">No profiles yet: create one under Providers first.</p>
								) : (
									<div className="grid grid-cols-2 gap-2">
										{profiles.map((p) => (
											<label key={p.ref} className="flex items-center gap-2 text-sm">
												<Checkbox checked={draft.selectedGuardrailProfiles.includes(p.ref)} onCheckedChange={() => toggleProfile(p.ref)} />
												{p.name}
												{p.custom && (
													<Badge variant="outline" className="font-normal">
														custom
													</Badge>
												)}
												{!p.enabled && <span className="text-muted-foreground text-xs">(disabled)</span>}
											</label>
										))}
									</div>
								)}
							</div>

							<div className="space-y-2 rounded-md border p-3">
								<h3 className="text-sm font-medium">Try it</h3>
								<div className="grid grid-cols-3 gap-2">
									<Select value={sample.phase} onValueChange={(v) => setSample({ ...sample, phase: v })}>
										<SelectTrigger>
											<SelectValue />
										</SelectTrigger>
										<SelectContent>
											<SelectItem value="input">Input</SelectItem>
											<SelectItem value="output">Output</SelectItem>
										</SelectContent>
									</Select>
									<Input
										className="col-span-2 font-mono text-xs"
										placeholder='Metadata, e.g. {"model": "gpt-4o"}'
										value={sample.metadata}
										onChange={(e) => setSample({ ...sample, metadata: e.target.value })}
									/>
								</div>
								<Textarea
									rows={3}
									placeholder="Sample text"
									value={sample.text}
									onChange={(e) => setSample({ ...sample, text: e.target.value })}
								/>
								<Button variant="outline" size="sm" onClick={test}>
									Test
								</Button>
								{result && (
									<div className="space-y-1 text-sm" data-testid="rule-test-result">
										{result.celError ? (
											<p className="text-destructive">Condition error: {result.celError}</p>
										) : !result.matched ? (
											<p className="text-muted-foreground">The condition doesn't match this metadata; the rule would not run.</p>
										) : (
											<>
												<p>
													Verdict: <Badge variant={result.verdict === "block" ? "destructive" : "outline"}>{String(result.verdict)}</Badge>
												</p>
												{result.detections.length > 0 && (
													<p className="text-muted-foreground">
														Matched: {[...new Set(result.detections.map((d) => d.entity_type))].join(", ")}
													</p>
												)}
												{result.reason && <p className="text-muted-foreground">{result.reason}</p>}
												{result.error && <p className="text-destructive">{result.error}</p>}
												{result.redacted && <pre className="bg-muted rounded p-2 text-xs whitespace-pre-wrap">{result.redacted}</pre>}
											</>
										)}
									</div>
								)}
							</div>

							{(draft.id ? canUpdate : canCreate) && (
								<div className="flex justify-end gap-2">
									<Button variant="outline" onClick={() => setDraft(null)}>
										Cancel
									</Button>
									<Button
										onClick={save}
										disabled={saving || !draft.name.trim() || draft.selectedGuardrailProfiles.length === 0}
										data-testid="save-guardrail-rule"
									>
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