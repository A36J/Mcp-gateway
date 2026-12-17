// Access profiles: what a holder may reach and spend. Edits change the
// template; holders get them when the edit is propagated.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { gwApi } from "@enterprise/lib/gwApi";
import { Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

interface BudgetLine {
	id?: string;
	max_limit: number;
	reset_duration: string;
}
interface RateLimit {
	request_max_limit?: number | null;
	request_reset_duration?: string | null;
	token_max_limit?: number | null;
	token_reset_duration?: string | null;
}
interface ProviderConfig {
	provider_name: string;
	all_models_allowed: boolean;
	allowed_models: string[];
	budgets?: BudgetLine[];
}
interface Profile {
	id: number;
	name: string;
	description: string | null;
	is_active: boolean;
	version: number;
	allow_all_providers: boolean;
	provider_configs: ProviderConfig[];
	budgets: BudgetLine[];
	rate_limit?: RateLimit;
	updated_at: string;
}
interface Version {
	version: number;
	changed_by: string;
	created_at: string;
}

const windows = ["1h", "1d", "1w", "1M", "1Q", "1Y"];
const rateWindows = ["1h", "1d", "1w", "1M", "1Y"];

interface Draft {
	id?: number;
	name: string;
	description: string;
	allowAll: boolean;
	providers: { name: string; models: string }[];
	budgets: BudgetLine[];
	requests: string;
	requestWindow: string;
	tokens: string;
	tokenWindow: string;
}

const empty: Draft = {
	name: "",
	description: "",
	allowAll: false,
	providers: [{ name: "openai", models: "*" }],
	budgets: [],
	requests: "",
	requestWindow: "1h",
	tokens: "",
	tokenWindow: "1d",
};

function toDraft(p: Profile): Draft {
	const rl = p.rate_limit;
	return {
		id: p.id,
		name: p.name,
		description: p.description ?? "",
		allowAll: p.allow_all_providers,
		providers: p.provider_configs.map((c) => ({ name: c.provider_name, models: c.all_models_allowed ? "*" : c.allowed_models.join(", ") })),
		budgets: p.budgets.map((b) => ({ id: b.id, max_limit: b.max_limit, reset_duration: b.reset_duration })),
		requests: rl?.request_max_limit ? String(rl.request_max_limit) : "",
		requestWindow: rl?.request_reset_duration ?? "1h",
		tokens: rl?.token_max_limit ? String(rl.token_max_limit) : "",
		tokenWindow: rl?.token_reset_duration ?? "1d",
	};
}

function toBody(d: Draft, existing?: Profile) {
	const rate: RateLimit = {};
	if (d.requests) Object.assign(rate, { request_max_limit: Number(d.requests), request_reset_duration: d.requestWindow });
	if (d.tokens) Object.assign(rate, { token_max_limit: Number(d.tokens), token_reset_duration: d.tokenWindow });
	return {
		name: d.name.trim(),
		description: d.description || null,
		allow_all_providers: d.allowAll,
		provider_configs: d.providers
			.filter((p) => p.name.trim())
			.map((p) => {
				const models = p.models
					.split(",")
					.map((m) => m.trim())
					.filter(Boolean);
				const prev = existing?.provider_configs.find((c) => c.provider_name === p.name.trim());
				return {
					provider_name: p.name.trim(),
					all_models_allowed: models.includes("*"),
					allowed_models: models.includes("*") ? [] : models,
					budgets: prev?.budgets ?? [],
				};
			}),
		budgets: d.budgets.filter((b) => b.max_limit > 0),
		rate_limit: Object.keys(rate).length ? rate : null,
	};
}

export default function AccessProfilesIndexView() {
	const canView = useRbac(RbacResource.AccessProfiles, RbacOperation.View);
	const canCreate = useRbac(RbacResource.AccessProfiles, RbacOperation.Create);
	const canEdit = useRbac(RbacResource.AccessProfiles, RbacOperation.Update);
	const canDelete = useRbac(RbacResource.AccessProfiles, RbacOperation.Delete);
	const [profiles, setProfiles] = useState<Profile[]>([]);
	const [draft, setDraft] = useState<Draft | null>(null);
	const [versions, setVersions] = useState<Version[]>([]);
	const [users, setUsers] = useState<{ id: string; email: string }[]>([]);
	const [assignee, setAssignee] = useState("");

	const load = useCallback(() => {
		gwApi<{ access_profiles: Profile[] }>("GET", "/governance/access-profiles?limit=500")
			.then((b) => setProfiles(b.access_profiles ?? []))
			.catch((e) => toast.error(e.message));
	}, []);
	useEffect(() => {
		if (canView) load();
	}, [canView, load]);

	const open = (p?: Profile) => {
		setDraft(p ? toDraft(p) : { ...empty, providers: [...empty.providers] });
		setVersions([]);
		setAssignee("");
		if (p) {
			gwApi<{ versions: Version[] }>("GET", `/governance/access-profiles/${p.id}/versions`)
				.then((b) => setVersions(b.versions ?? []))
				.catch(() => setVersions([]));
			gwApi<{ users: { id: string; email: string }[] }>("GET", "/gw/users")
				.then((b) => setUsers(b.users ?? []))
				.catch(() => setUsers([]));
		}
	};

	const save = async (propagate: boolean) => {
		if (!draft) return;
		const existing = profiles.find((p) => p.id === draft.id);
		try {
			const body = toBody(draft, existing);
			const res = draft.id
				? await gwApi<{ access_profile: Profile }>("PUT", `/governance/access-profiles/${draft.id}`, body)
				: await gwApi<{ access_profile: Profile }>("POST", "/governance/access-profiles", body);
			if (propagate && draft.id) {
				const r = await gwApi<{ affected_users: number }>("POST", `/governance/access-profiles/${draft.id}/propagate`, {
					fields: ["provider_configs", "budgets", "rate_limit"],
				});
				toast.success(`Saved and applied to ${r.affected_users} holder(s)`);
			} else {
				toast.success(draft.id ? "Saved. Holders get the change when you apply it." : "Access profile created");
			}
			setDraft(null);
			load();
			return res;
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const act = async (method: string, path: string, done: string) => {
		try {
			await gwApi(method, path);
			toast.success(done);
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	const assign = async () => {
		if (!draft?.id || !assignee) return;
		try {
			await gwApi("POST", `/governance/users/${encodeURIComponent(assignee)}/access-profiles`, { profile_id: draft.id });
			toast.success("Access profile assigned");
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	if (!canView) return <p className="text-muted-foreground p-6 text-sm">You don't have access to access profiles.</p>;
	const set = (patch: Partial<Draft>) => setDraft((d) => (d ? { ...d, ...patch } : d));
	return (
		<div className="w-full space-y-4 p-6" data-testid="gw-profiles-view">
			<div className="flex items-start justify-between gap-4">
				<div>
					<h2 className="text-lg font-semibold">Access profiles</h2>
					<p className="text-muted-foreground text-sm">
						Templates of providers, models and limits. Users, teams, business units and customers each get their own copy.
					</p>
				</div>
				{canCreate && (
					<Button size="sm" onClick={() => open()} data-testid="gw-profile-new">
						<Plus className="mr-2 h-4 w-4" />
						New profile
					</Button>
				)}
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Name</TableHead>
						<TableHead>Providers</TableHead>
						<TableHead>Budgets</TableHead>
						<TableHead>Version</TableHead>
						<TableHead>Status</TableHead>
						<TableHead />
					</TableRow>
				</TableHeader>
				<TableBody>
					{profiles.map((p) => (
						<TableRow key={p.id} className="cursor-pointer" onClick={() => open(p)} data-testid="gw-profile-row">
							<TableCell>
								<div className="font-medium">{p.name}</div>
								{p.description && <div className="text-muted-foreground text-xs">{p.description}</div>}
							</TableCell>
							<TableCell className="text-sm">
								{p.allow_all_providers ? "All providers" : p.provider_configs.map((c) => c.provider_name).join(", ") || "None"}
							</TableCell>
							<TableCell className="text-sm">{p.budgets.map((b) => `$${b.max_limit}/${b.reset_duration}`).join(", ") || "None"}</TableCell>
							<TableCell>v{p.version}</TableCell>
							<TableCell>
								<Badge variant={p.is_active ? "secondary" : "outline"}>{p.is_active ? "active" : "inactive"}</Badge>
							</TableCell>
							<TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
								{canEdit && (
									<Button
										variant="ghost"
										size="sm"
										onClick={() =>
											act("PUT", `/governance/access-profiles/${p.id}/${p.is_active ? "deactivate" : "activate"}`, p.is_active ? "Deactivated" : "Activated")
										}
									>
										{p.is_active ? "Deactivate" : "Activate"}
									</Button>
								)}
								{canDelete && (
									<Button variant="ghost" size="sm" onClick={() => act("DELETE", `/governance/access-profiles/${p.id}`, "Deleted")}>
										<Trash2 className="h-4 w-4" />
									</Button>
								)}
							</TableCell>
						</TableRow>
					))}
					{profiles.length === 0 && (
						<TableRow>
							<TableCell colSpan={6} className="text-muted-foreground text-center text-sm">
								No access profiles yet.
							</TableCell>
						</TableRow>
					)}
				</TableBody>
			</Table>
			<Sheet open={!!draft} onOpenChange={(o) => !o && setDraft(null)}>
				<SheetContent className="w-full overflow-y-auto sm:max-w-xl" data-testid="gw-profile-editor">
					{draft && (
						<>
							<SheetHeader>
								<div className="flex flex-col gap-1">
									<SheetTitle>{draft.id ? draft.name : "New access profile"}</SheetTitle>
									<SheetDescription>Use * for every model of a provider.</SheetDescription>
								</div>
							</SheetHeader>
							<div className="space-y-4 px-4 pb-6 text-sm">
								<Input placeholder="Name" value={draft.name} onChange={(e) => set({ name: e.target.value })} data-testid="gw-profile-name" />
								<Input placeholder="Description" value={draft.description} onChange={(e) => set({ description: e.target.value })} />
								<label className="flex items-center gap-2">
									<Checkbox checked={draft.allowAll} onCheckedChange={(v) => set({ allowAll: !!v })} />
									Allow every provider (listed ones keep their model lists)
								</label>
								<div className="space-y-2">
									<div className="font-medium">Providers</div>
									{draft.providers.map((p, i) => (
										<div key={i} className="flex gap-2">
											<Input
												className="w-36"
												placeholder="provider"
												value={p.name}
												onChange={(e) => set({ providers: draft.providers.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)) })}
											/>
											<Input
												placeholder="models, comma separated"
												value={p.models}
												onChange={(e) => set({ providers: draft.providers.map((x, j) => (j === i ? { ...x, models: e.target.value } : x)) })}
											/>
											<Button variant="ghost" size="sm" onClick={() => set({ providers: draft.providers.filter((_, j) => j !== i) })}>
												<Trash2 className="h-4 w-4" />
											</Button>
										</div>
									))}
									<Button variant="outline" size="sm" onClick={() => set({ providers: [...draft.providers, { name: "", models: "*" }] })}>
										Add provider
									</Button>
								</div>
								<div className="space-y-2">
									<div className="font-medium">Budgets (dollars)</div>
									{draft.budgets.map((b, i) => (
										<div key={i} className="flex gap-2">
											<Input
												type="number"
												className="w-36"
												value={b.max_limit}
												onChange={(e) => set({ budgets: draft.budgets.map((x, j) => (j === i ? { ...x, max_limit: Number(e.target.value) } : x)) })}
											/>
											<Select
												value={b.reset_duration}
												onValueChange={(v) => set({ budgets: draft.budgets.map((x, j) => (j === i ? { ...x, reset_duration: v } : x)) })}
											>
												<SelectTrigger className="w-28">
													<SelectValue />
												</SelectTrigger>
												<SelectContent>
													{windows.map((w) => (
														<SelectItem key={w} value={w}>
															per {w}
														</SelectItem>
													))}
												</SelectContent>
											</Select>
											<Button variant="ghost" size="sm" onClick={() => set({ budgets: draft.budgets.filter((_, j) => j !== i) })}>
												<Trash2 className="h-4 w-4" />
											</Button>
										</div>
									))}
									<Button variant="outline" size="sm" onClick={() => set({ budgets: [...draft.budgets, { max_limit: 10, reset_duration: "1d" }] })}>
										Add budget
									</Button>
								</div>
								<div className="space-y-2">
									<div className="font-medium">Rate limit</div>
									{(
										[
											["requests", "requestWindow", "requests"],
											["tokens", "tokenWindow", "tokens"],
										] as const
									).map(([k, w, label]) => (
										<div key={k} className="flex items-center gap-2">
											<Input
												type="number"
												className="w-36"
												placeholder={`max ${label}`}
												value={draft[k]}
												onChange={(e) => set({ [k]: e.target.value } as Partial<Draft>)}
											/>
											<Select value={draft[w]} onValueChange={(v) => set({ [w]: v } as Partial<Draft>)}>
												<SelectTrigger className="w-28">
													<SelectValue />
												</SelectTrigger>
												<SelectContent>
													{rateWindows.map((x) => (
														<SelectItem key={x} value={x}>
															per {x}
														</SelectItem>
													))}
												</SelectContent>
											</Select>
										</div>
									))}
								</div>
								<div className="flex flex-wrap gap-2">
									{(draft.id ? canEdit : canCreate) && (
										<Button size="sm" onClick={() => save(false)} data-testid="gw-profile-save">
											Save
										</Button>
									)}
									{draft.id && canEdit && canCreate && (
										<Button size="sm" variant="outline" onClick={() => save(true)} data-testid="gw-profile-save-apply">
											Save and apply to holders
										</Button>
									)}
								</div>
								{draft.id && (
									<div className="space-y-2">
										<div className="font-medium">Give to a user</div>
										<div className="flex gap-2">
											<Select value={assignee} onValueChange={setAssignee}>
												<SelectTrigger className="w-64">
													<SelectValue placeholder="Choose a user" />
												</SelectTrigger>
												<SelectContent>
													{users.map((u) => (
														<SelectItem key={u.id} value={u.id}>
															{u.email}
														</SelectItem>
													))}
												</SelectContent>
											</Select>
											<Button size="sm" variant="outline" disabled={!assignee} onClick={assign} data-testid="gw-profile-assign">
												Assign
											</Button>
										</div>
									</div>
								)}
								{versions.length > 0 && (
									<div className="space-y-1">
										<div className="font-medium">History</div>
										{versions.map((v) => (
											<div key={v.version} className="text-muted-foreground flex justify-between text-xs">
												<span>
													v{v.version} by {v.changed_by || "unknown"}
												</span>
												<span>{new Date(v.created_at).toLocaleString()}</span>
											</div>
										))}
									</div>
								)}
							</div>
						</>
					)}
				</SheetContent>
			</Sheet>
		</div>
	);
}
