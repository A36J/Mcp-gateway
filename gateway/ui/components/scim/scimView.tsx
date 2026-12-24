// Single sign-on: the identity provider people sign in with, and the rules
// that turn their claims into a role, teams, business units and profiles.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { gwApi } from "@enterprise/lib/gwApi";
import { announceProviders } from "@enterprise/lib/store/apis/scimApi";
import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

interface Provider {
	id: string;
	name: string;
	type: string;
	enabled: boolean;
	issuer_url?: string;
	server_url?: string;
	realm?: string;
	client_id: string;
	client_secret_set: boolean;
	audience?: string;
	scopes?: string;
	token_source: string;
	user_id_claim: string;
	email_claim: string;
	name_claim: string;
	role_claim?: string;
	role_resolution: string;
	min_session_duration_seconds: number;
	callback_url: string;
}
interface Rule {
	kind: string;
	attribute: string;
	operator: string;
	value: string;
	target: string;
}
type Draft = Partial<Provider> & { type: string; name: string; client_id: string; enabled: boolean; secret: string; rules: Rule[] };

const KINDS = [
	["role", "Role"],
	["team", "Team"],
	["business_unit", "Business unit"],
	["access_profile", "Access profile"],
];
const OPERATORS = [
	["equals", "equals"],
	["contains", "contains"],
	["any", "has any value"],
];

function emptyDraft(): Draft {
	return { type: "keycloak", name: "Keycloak", client_id: "", enabled: true, secret: "", rules: [newRule("keycloak")] };
}

function newRule(type: string): Rule {
	return { kind: "role", attribute: type === "keycloak" ? "realm_access.roles" : "groups", operator: "contains", value: "", target: "" };
}

function Pick({ label, value, options, onChange }: { label: string; value: string; options: string[][]; onChange: (v: string) => void }) {
	return (
		<Select value={value} onValueChange={onChange}>
			<SelectTrigger className="w-40" aria-label={label}>
				<SelectValue />
			</SelectTrigger>
			<SelectContent>
				{options.map(([v, text]) => (
					<SelectItem key={v} value={v}>
						{text}
					</SelectItem>
				))}
			</SelectContent>
		</Select>
	);
}

export default function SCIMView() {
	const canView = useRbac(RbacResource.UserProvisioning, RbacOperation.View);
	const canCreate = useRbac(RbacResource.UserProvisioning, RbacOperation.Create);
	const canUpdate = useRbac(RbacResource.UserProvisioning, RbacOperation.Update);
	const canDelete = useRbac(RbacResource.UserProvisioning, RbacOperation.Delete);
	const [providers, setProviders] = useState<Provider[] | null>(null);
	const [callback, setCallback] = useState("");
	const [draft, setDraft] = useState<Draft | null>(null);
	const [saving, setSaving] = useState(false);
	const [checks, setChecks] = useState<Record<string, string>>({});

	const load = useCallback(() => {
		gwApi<{ providers: Provider[]; callback_url: string }>("GET", "/gw/identity-providers")
			.then((b) => {
				setProviders(b.providers ?? []);
				setCallback(b.callback_url);
			})
			.catch((e) => toast.error(e.message));
	}, []);
	useEffect(() => {
		if (canView) load();
	}, [canView, load]);

	const set = (patch: Partial<Draft>) => setDraft((d) => (d ? { ...d, ...patch } : d));
	const setRule = (i: number, patch: Partial<Rule>) =>
		setDraft((d) => (d ? { ...d, rules: d.rules.map((r, j) => (j === i ? { ...r, ...patch } : r)) } : d));
	const moveRule = (i: number, by: number) =>
		setDraft((d) => {
			if (!d || !d.rules[i + by]) return d;
			const rules = [...d.rules];
			[rules[i], rules[i + by]] = [rules[i + by], rules[i]];
			return { ...d, rules };
		});

	const open = async (p: Provider) => {
		try {
			const b = await gwApi<{ rules: Rule[] }>("GET", `/gw/identity-providers/${p.id}/rules`);
			setDraft({ ...p, secret: "", rules: b.rules ?? [] });
		} catch (e) {
			toast.error((e as Error).message);
		}
	};
	const check = async (id: string) => {
		setChecks((c) => ({ ...c, [id]: "Checking…" }));
		try {
			const r = await gwApi<{ ok: boolean; error?: string }>("POST", `/gw/identity-providers/${id}/verify`);
			setChecks((c) => ({ ...c, [id]: r.ok ? "Reachable" : (r.error ?? "Not reachable") }));
		} catch (e) {
			setChecks((c) => ({ ...c, [id]: (e as Error).message }));
		}
	};
	const save = async () => {
		if (!draft) return;
		setSaving(true);
		const { id, secret, rules, client_secret_set: _set, callback_url: _url, ...body } = draft;
		try {
			const saved = await gwApi<Provider>(id ? "PUT" : "POST", `/gw/identity-providers${id ? `/${id}` : ""}`, {
				...body,
				// Left out, the stored secret stays.
				...(secret ? { client_secret: secret } : {}),
			});
			// Kept even if the rules are refused, so a second save updates it.
			set({ id: saved.id });
			await gwApi("PUT", `/gw/identity-providers/${saved.id}/rules`, { rules });
			toast.success("Saved");
			setDraft(null);
			void check(saved.id);
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			setSaving(false);
			load();
			announceProviders();
		}
	};
	const remove = async (p: Provider) => {
		if (!window.confirm(`Delete ${p.name}? People who sign in with it can't sign in until another provider is set up.`)) return;
		try {
			await gwApi("DELETE", `/gw/identity-providers/${p.id}`);
			load();
			announceProviders();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You don't have access to single sign-on settings.</p>;
	}
	const keycloak = draft?.type === "keycloak";
	const canSave = draft?.id ? canUpdate : canCreate;
	const complete =
		!!draft?.name.trim() && !!draft.client_id.trim() && (keycloak ? !!draft.server_url && !!draft.realm : !!draft?.issuer_url);
	return (
		<div className="space-y-4 p-6" data-testid="gw-sso-view">
			<div className="flex items-end justify-between gap-4">
				<div>
					<h2 className="text-lg font-semibold">Single sign-on</h2>
					<p className="text-muted-foreground text-sm">
						People sign in with your identity provider. Only one provider is active at a time; enabling one turns the others off.
					</p>
				</div>
				{canCreate && (
					<Button onClick={() => setDraft(emptyDraft())} data-testid="gw-sso-new">
						<Plus className="h-4 w-4" /> Add provider
					</Button>
				)}
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Name</TableHead>
						<TableHead>Type</TableHead>
						<TableHead>Status</TableHead>
						<TableHead>Connection</TableHead>
						<TableHead />
					</TableRow>
				</TableHeader>
				<TableBody>
					{(providers ?? []).map((p) => (
						<TableRow key={p.id}>
							<TableCell className="font-medium">{p.name}</TableCell>
							<TableCell>{p.type === "keycloak" ? "Keycloak" : "OpenID Connect"}</TableCell>
							<TableCell>
								<Badge variant={p.enabled ? "default" : "outline"}>{p.enabled ? "Active" : "Off"}</Badge>
							</TableCell>
							<TableCell className="text-muted-foreground max-w-80 truncate text-sm" title={checks[p.id]}>
								{checks[p.id] ?? "Not checked"}
							</TableCell>
							<TableCell className="space-x-2 text-right">
								{canUpdate && (
									<Button size="sm" variant="outline" onClick={() => check(p.id)}>
										Check
									</Button>
								)}
								<Button size="sm" variant="outline" onClick={() => open(p)} aria-label={`Open ${p.name}`}>
									{canUpdate ? "Edit" : "View"}
								</Button>
								{canDelete && (
									<Button size="sm" variant="ghost" onClick={() => remove(p)} aria-label={`Delete ${p.name}`}>
										Delete
									</Button>
								)}
							</TableCell>
						</TableRow>
					))}
					{providers?.length === 0 && (
						<TableRow>
							<TableCell colSpan={5} className="text-muted-foreground text-center text-sm">
								No identity provider yet. Only the built-in administrator can sign in.
							</TableCell>
						</TableRow>
					)}
				</TableBody>
			</Table>

			<Sheet open={!!draft} onOpenChange={(v) => !v && setDraft(null)}>
				<SheetContent className="w-full overflow-y-auto p-6 sm:max-w-2xl">
					<SheetHeader className="flex-col items-start p-0">
						<SheetTitle>{draft?.id ? draft.name : "Add an identity provider"}</SheetTitle>
						<SheetDescription>The provider must be reachable from the gateway over https.</SheetDescription>
					</SheetHeader>
					{draft && (
						<div className="space-y-5 py-4">
							<div className="grid grid-cols-2 gap-4">
								<Field id="sso-name" label="Name" value={draft.name} onChange={(name) => set({ name })} />
								<div className="space-y-1">
									<span className="text-sm font-medium">Type</span>
									<Pick
										label="Provider type"
										value={draft.type}
										options={[
											["keycloak", "Keycloak"],
											["generic", "OpenID Connect"],
										]}
										// Each type reads people from its own token by default.
										onChange={(type) => set({ type, token_source: "" })}
									/>
								</div>
								{keycloak ? (
									<>
										<Field
											id="sso-server"
											label="Server URL"
											placeholder="https://keycloak.example.com"
											value={draft.server_url}
											onChange={(server_url) => set({ server_url })}
										/>
										<Field id="sso-realm" label="Realm" value={draft.realm} onChange={(realm) => set({ realm })} />
									</>
								) : (
									<Field
										id="sso-issuer"
										label="Issuer URL"
										placeholder="https://login.example.com"
										value={draft.issuer_url}
										onChange={(issuer_url) => set({ issuer_url })}
									/>
								)}
								<Field id="sso-client" label="Client ID" value={draft.client_id} onChange={(client_id) => set({ client_id })} />
								<Field
									id="sso-secret"
									label="Client secret"
									type="password"
									placeholder={draft.client_secret_set ? "Stored; type to replace" : ""}
									value={draft.secret}
									onChange={(secret) => set({ secret })}
								/>
							</div>
							{callback && (
								<p className="text-muted-foreground text-sm">
									Redirect URL to register with the provider: <code className="break-all">{callback}</code>
								</p>
							)}
							<label className="flex items-center gap-2 text-sm">
								<Checkbox checked={draft.enabled} onCheckedChange={(v) => set({ enabled: v === true })} /> Active: people sign in with this
								provider
							</label>

							<div className="space-y-2">
								<div className="flex items-center justify-between">
									<h3 className="text-sm font-medium">What people get when they sign in</h3>
									<Button variant="outline" size="sm" onClick={() => set({ rules: [...draft.rules, newRule(draft.type)] })}>
										<Plus className="h-4 w-4" /> Add rule
									</Button>
								</div>
								<p className="text-muted-foreground text-xs">
									Someone who matches no role rule is refused. If several role rules match, the role with the most permissions wins, or the
									first one, as chosen below. Targets are names, such as Viewer.
								</p>
								{draft.rules.map((r, i) => (
									<div key={i} className="flex flex-wrap items-center gap-2 rounded-md border p-2" data-testid="gw-sso-rule">
										<Pick label="Gives" value={r.kind} options={KINDS} onChange={(kind) => setRule(i, { kind })} />
										<Input
											className="w-40"
											aria-label="Target name"
											placeholder="Name"
											value={r.target}
											onChange={(e) => setRule(i, { target: e.target.value })}
										/>
										<span className="text-sm">when</span>
										<Input
											className="w-44"
											aria-label="Claim"
											placeholder="Claim"
											value={r.attribute}
											onChange={(e) => setRule(i, { attribute: e.target.value })}
										/>
										<Pick label="Operator" value={r.operator} options={OPERATORS} onChange={(operator) => setRule(i, { operator })} />
										{r.operator !== "any" && (
											<Input
												className="w-40"
												aria-label="Claim value"
												placeholder="Value"
												value={r.value}
												onChange={(e) => setRule(i, { value: e.target.value })}
											/>
										)}
										<Button variant="ghost" size="icon" aria-label="Move rule up" disabled={i === 0} onClick={() => moveRule(i, -1)}>
											<ArrowUp className="h-4 w-4" />
										</Button>
										<Button
											variant="ghost"
											size="icon"
											aria-label="Move rule down"
											disabled={i === draft.rules.length - 1}
											onClick={() => moveRule(i, 1)}
										>
											<ArrowDown className="h-4 w-4" />
										</Button>
										<Button
											variant="ghost"
											size="icon"
											aria-label="Remove rule"
											onClick={() => set({ rules: draft.rules.filter((_, j) => j !== i) })}
										>
											<Trash2 className="h-4 w-4" />
										</Button>
									</div>
								))}
							</div>

							<details className="space-y-3">
								<summary className="cursor-pointer text-sm font-medium">Advanced</summary>
								<div className="grid grid-cols-2 gap-4 pt-3">
									<div className="space-y-1">
										<span className="text-sm font-medium">If several roles match</span>
										<Pick
											label="Role choice"
											value={draft.role_resolution || "highest_permission_count"}
											options={[
												["highest_permission_count", "Most permissions"],
												["order", "First rule"],
											]}
											onChange={(role_resolution) => set({ role_resolution })}
										/>
									</div>
									<div className="space-y-1">
										<span className="text-sm font-medium">Read people from</span>
										<Pick
											label="Token"
											value={draft.token_source || (keycloak ? "access_token" : "id_token")}
											options={[
												["id_token", "ID token"],
												["access_token", "Access token"],
											]}
											onChange={(token_source) => set({ token_source })}
										/>
									</div>
									<Field
										id="sso-audience"
										label="Required audience"
										placeholder="Empty: this client"
										value={draft.audience}
										onChange={(audience) => set({ audience })}
									/>
									<Field
										id="sso-scopes"
										label="Scopes"
										placeholder="openid profile email offline_access"
										value={draft.scopes}
										onChange={(scopes) => set({ scopes })}
									/>
									<Field
										id="sso-email"
										label="Email claim"
										placeholder="email"
										value={draft.email_claim}
										onChange={(email_claim) => set({ email_claim })}
									/>
									<Field
										id="sso-namec"
										label="Name claim"
										placeholder="name"
										value={draft.name_claim}
										onChange={(name_claim) => set({ name_claim })}
									/>
								</div>
							</details>

							<div className="flex justify-end gap-2">
								<Button variant="outline" onClick={() => setDraft(null)}>
									{canSave ? "Cancel" : "Close"}
								</Button>
								{canSave && (
									<Button onClick={save} disabled={saving || !complete} data-testid="gw-sso-save">
										{saving ? "Saving…" : "Save"}
									</Button>
								)}
							</div>
						</div>
					)}
				</SheetContent>
			</Sheet>
		</div>
	);
}

function Field(props: {
	id: string;
	label: string;
	value?: string;
	type?: string;
	placeholder?: string;
	onChange: (value: string) => void;
}) {
	return (
		<div className="space-y-1">
			<label className="text-sm font-medium" htmlFor={props.id}>
				{props.label}
			</label>
			<Input
				id={props.id}
				type={props.type}
				autoComplete="off"
				placeholder={props.placeholder}
				value={props.value ?? ""}
				onChange={(e) => props.onChange(e.target.value)}
			/>
		</div>
	);
}