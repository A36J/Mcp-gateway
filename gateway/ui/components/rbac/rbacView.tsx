// Roles: what each role may do (permissions) and see (data access scope).
// The server refuses any change that would grant more than you hold.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { gwApi } from "@enterprise/lib/gwApi";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

interface Role {
	id: number;
	name: string;
	description: string;
	is_system_role: boolean;
	dac: string;
}
interface Permission {
	id: number;
	resource: string;
	operation: string;
}

const SCOPES: [string, string][] = [
	["own-data", "Own data"],
	["team-data", "Team data"],
	["business-unit-data", "Business unit data"],
	["customer-data", "Customer data"],
	["all-data", "All data"],
];

function RoleEditor({ role, catalogue, canUpdate, onSaved }: { role: Role; catalogue: Permission[]; canUpdate: boolean; onSaved: () => void }) {
	const [granted, setGranted] = useState<Set<number>>(new Set());
	const [dac, setDac] = useState(role.dac);
	const [saving, setSaving] = useState(false);
	useEffect(() => {
		setDac(role.dac);
		gwApi<{ permissions: Permission[] }>("GET", `/governance/rbac/roles/${role.id}/permissions`)
			.then((b) => setGranted(new Set((b.permissions ?? []).map((p) => p.id))))
			.catch((e) => toast.error(e.message));
	}, [role]);
	const byResource = useMemo(() => {
		const m = new Map<string, Permission[]>();
		for (const p of catalogue) m.set(p.resource, [...(m.get(p.resource) ?? []), p]);
		return [...m.entries()];
	}, [catalogue]);
	const toggle = (id: number) =>
		setGranted((g) => {
			const n = new Set(g);
			if (n.has(id)) n.delete(id);
			else n.add(id);
			return n;
		});
	const save = async () => {
		setSaving(true);
		try {
			if (dac !== role.dac) await gwApi("PUT", `/governance/rbac/roles/${role.id}`, { dac });
			await gwApi("PUT", `/governance/rbac/roles/${role.id}/permissions`, { permission_ids: [...granted] });
			toast.success(`Saved ${role.name}`);
			onSaved();
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			setSaving(false);
		}
	};
	return (
		<div className="space-y-3" data-testid="gw-role-editor">
			<div className="flex items-center gap-3">
				<span className="text-sm font-medium">Data access</span>
				<select className="border-input h-8 rounded-sm border bg-transparent px-2 text-sm" value={dac} disabled={!canUpdate} onChange={(e) => setDac(e.target.value)}>
					{SCOPES.map(([v, label]) => (
						<option key={v} value={v}>
							{label}
						</option>
					))}
				</select>
			</div>
			<div className="max-h-[60vh] space-y-0 overflow-y-auto pr-2">
				{byResource.map(([res, perms]) => (
					<div key={res} className="flex items-center justify-between gap-4 border-b py-1 text-sm">
						<span>{res}</span>
						<span className="flex flex-wrap justify-end gap-x-3 gap-y-1">
							{perms.map((p) => (
								<label key={p.id} className="flex items-center gap-1 text-xs">
									<input type="checkbox" checked={granted.has(p.id)} disabled={!canUpdate} onChange={() => toggle(p.id)} />
									{p.operation}
								</label>
							))}
						</span>
					</div>
				))}
			</div>
			{canUpdate && (
				<Button onClick={save} disabled={saving} data-testid="gw-role-save">
					Save
				</Button>
			)}
		</div>
	);
}

export default function RBACView() {
	const canView = useRbac(RbacResource.RBAC, RbacOperation.View);
	const canCreate = useRbac(RbacResource.RBAC, RbacOperation.Create);
	const canUpdate = useRbac(RbacResource.RBAC, RbacOperation.Update);
	const canDelete = useRbac(RbacResource.RBAC, RbacOperation.Delete);
	const [roles, setRoles] = useState<Role[]>([]);
	const [catalogue, setCatalogue] = useState<Permission[]>([]);
	const [selected, setSelected] = useState<Role | null>(null);
	const [name, setName] = useState("");

	const load = useCallback(() => {
		gwApi<{ roles: Role[] }>("GET", "/governance/rbac/roles")
			.then((b) => {
				setRoles(b.roles ?? []);
				setSelected((s) => (s ? (b.roles ?? []).find((r) => r.id === s.id) ?? null : null));
			})
			.catch((e) => toast.error(e.message));
	}, []);
	useEffect(() => {
		if (!canView) return;
		load();
		gwApi<{ permissions: Permission[] }>("GET", "/governance/rbac/permissions")
			.then((b) => setCatalogue(b.permissions ?? []))
			.catch(() => setCatalogue([]));
	}, [canView, load]);

	const create = async () => {
		try {
			await gwApi("POST", "/governance/rbac/roles", { name: name.trim(), dac: "own-data" });
			setName("");
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};
	const remove = async (r: Role) => {
		if (!window.confirm(`Delete the role ${r.name}?`)) return;
		try {
			await gwApi("DELETE", `/governance/rbac/roles/${r.id}`);
			if (selected?.id === r.id) setSelected(null);
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You don't have access to roles.</p>;
	}
	return (
		<div className="grid gap-6 lg:grid-cols-[22rem_1fr]" data-testid="gw-rbac-view">
			<div className="space-y-3">
				<h2 className="text-lg font-semibold">Roles</h2>
				{canCreate && (
					<div className="flex gap-2">
						<Input placeholder="new_role_name" value={name} onChange={(e) => setName(e.target.value)} />
						<Button disabled={!name.trim()} onClick={create} data-testid="gw-role-create">
							Create
						</Button>
					</div>
				)}
				<Table>
					<TableHeader>
						<TableRow>
							<TableHead>Role</TableHead>
							<TableHead>Data</TableHead>
							<TableHead />
						</TableRow>
					</TableHeader>
					<TableBody>
						{roles.map((r) => (
							<TableRow key={r.id} className={selected?.id === r.id ? "bg-muted" : "cursor-pointer"} onClick={() => setSelected(r)} data-testid="gw-role-row">
								<TableCell>
									<span className="font-medium">{r.name}</span> {r.is_system_role && <Badge variant="outline">system</Badge>}
								</TableCell>
								<TableCell className="text-xs">{SCOPES.find(([v]) => v === r.dac)?.[1] ?? r.dac}</TableCell>
								<TableCell className="text-right">
									{canDelete && !r.is_system_role && (
										<Button
											size="sm"
											variant="ghost"
											onClick={(e) => {
												e.stopPropagation();
												remove(r);
											}}
										>
											Delete
										</Button>
									)}
								</TableCell>
							</TableRow>
						))}
					</TableBody>
				</Table>
			</div>
			<div>
				{selected ? (
					<RoleEditor role={selected} catalogue={catalogue} canUpdate={canUpdate} onSaved={load} />
				) : (
					<p className="text-muted-foreground text-sm">Pick a role to see what it can do.</p>
				)}
			</div>
		</div>
	);
}
