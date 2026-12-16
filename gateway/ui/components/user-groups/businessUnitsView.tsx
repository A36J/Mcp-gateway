// Business units: groups of users that can own keys. Names can't change.
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { gwApi } from "@enterprise/lib/gwApi";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { Fragment, useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

interface BU {
	id: string;
	name: string;
	user_count: number;
	customer_count: number;
}
interface Member {
	id: string;
	name: string;
	email: string;
	source: string;
}
interface UserRow {
	id: string;
	email: string;
	name: string;
}

function Members({ bu, canEdit, onChange }: { bu: BU; canEdit: boolean; onChange: () => void }) {
	const [members, setMembers] = useState<Member[]>([]);
	const [users, setUsers] = useState<UserRow[]>([]);
	const [pick, setPick] = useState("");
	const load = useCallback(() => {
		gwApi<{ users: Member[] }>("GET", `/governance/business-units/${bu.id}/users?limit=500`)
			.then((b) => setMembers(b.users ?? []))
			.catch((e) => toast.error(e.message));
	}, [bu.id]);
	useEffect(() => {
		load();
		if (canEdit) {
			gwApi<{ users: UserRow[] }>("GET", "/gw/users")
				.then((b) => setUsers(b.users ?? []))
				.catch(() => setUsers([]));
		}
	}, [load, canEdit]);
	const run = async (fn: () => Promise<unknown>) => {
		try {
			await fn();
			load();
			onChange();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};
	const candidates = users.filter((u) => !members.some((m) => m.id === u.id));
	return (
		<div className="bg-muted/40 space-y-2 rounded-sm p-3" data-testid="gw-bu-members">
			{members.map((m) => (
				<div key={m.id} className="flex items-center justify-between text-sm">
					<span>
						{m.name || m.email} <span className="text-muted-foreground text-xs">({m.source === "claims" ? "from identity provider" : "manual"})</span>
					</span>
					{canEdit && (
						<Button size="sm" variant="ghost" onClick={() => run(() => gwApi("DELETE", `/governance/business-units/${bu.id}/users/${m.id}`))}>
							Remove
						</Button>
					)}
				</div>
			))}
			{members.length === 0 && <p className="text-muted-foreground text-sm">No members yet.</p>}
			{canEdit && candidates.length > 0 && (
				<div className="flex gap-2">
					<select className="border-input h-8 rounded-sm border bg-transparent px-2 text-sm" value={pick} onChange={(e) => setPick(e.target.value)}>
						<option value="">Add a user…</option>
						{candidates.map((u) => (
							<option key={u.id} value={u.id}>
								{u.name || u.email}
							</option>
						))}
					</select>
					<Button size="sm" disabled={!pick} onClick={() => run(() => gwApi("POST", `/governance/business-units/${bu.id}/users`, { user_id: pick }).then(() => setPick("")))}>
						Add
					</Button>
				</div>
			)}
		</div>
	);
}

export function BusinessUnitsView() {
	const canView = useRbac(RbacResource.BusinessUnits, RbacOperation.View);
	const canCreate = useRbac(RbacResource.BusinessUnits, RbacOperation.Create);
	const canUpdate = useRbac(RbacResource.BusinessUnits, RbacOperation.Update);
	const canDelete = useRbac(RbacResource.BusinessUnits, RbacOperation.Delete);
	const [units, setUnits] = useState<BU[]>([]);
	const [name, setName] = useState("");
	const [open, setOpen] = useState<string | null>(null);

	const load = useCallback(() => {
		gwApi<{ business_units: BU[] }>("GET", "/governance/business-units?limit=500")
			.then((b) => setUnits(b.business_units ?? []))
			.catch((e) => toast.error(e.message));
	}, []);
	useEffect(() => {
		if (canView) load();
	}, [canView, load]);

	const create = async () => {
		try {
			await gwApi("POST", "/governance/business-units", { name });
			setName("");
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};
	const remove = async (bu: BU) => {
		if (!window.confirm(`Delete ${bu.name}? Its memberships go; its keys stay, without an owner.`)) return;
		try {
			await gwApi("DELETE", `/governance/business-units/${bu.id}`);
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You don't have access to business units.</p>;
	}
	return (
		<div className="space-y-4" data-testid="gw-business-units-view">
			<div className="flex items-end justify-between gap-4">
				<div>
					<h2 className="text-lg font-semibold">Business units</h2>
					<p className="text-muted-foreground text-sm">Groups of users that can own keys and be linked to customers.</p>
				</div>
				{canCreate && (
					<div className="flex gap-2">
						<Input className="w-56" placeholder="New business unit" value={name} onChange={(e) => setName(e.target.value)} />
						<Button disabled={!name.trim()} onClick={create} data-testid="gw-bu-create">
							Create
						</Button>
					</div>
				)}
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Name</TableHead>
						<TableHead>Users</TableHead>
						<TableHead>Customers</TableHead>
						<TableHead />
					</TableRow>
				</TableHeader>
				<TableBody>
					{units.map((bu) => (
						<Fragment key={bu.id}>
							<TableRow data-testid="gw-bu-row">
								<TableCell className="font-medium">{bu.name}</TableCell>
								<TableCell>{bu.user_count}</TableCell>
								<TableCell>{bu.customer_count}</TableCell>
								<TableCell className="space-x-2 text-right">
									<Button size="sm" variant="outline" onClick={() => setOpen(open === bu.id ? null : bu.id)}>
										{open === bu.id ? "Hide members" : "Members"}
									</Button>
									{canDelete && (
										<Button size="sm" variant="ghost" onClick={() => remove(bu)}>
											Delete
										</Button>
									)}
								</TableCell>
							</TableRow>
							{open === bu.id && (
								<TableRow>
									<TableCell colSpan={4}>
										<Members bu={bu} canEdit={canUpdate} onChange={load} />
									</TableCell>
								</TableRow>
							)}
						</Fragment>
					))}
					{units.length === 0 && (
						<TableRow>
							<TableCell colSpan={4} className="text-muted-foreground text-center text-sm">
								No business units to show.
							</TableCell>
						</TableRow>
					)}
				</TableBody>
			</Table>
		</div>
	);
}
