// Users: who has signed in, their role and groups. Role changes go through
// the escalation guard on the server.
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { gwApi } from "@enterprise/lib/gwApi";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

interface UserRow {
	id: string;
	email: string;
	name: string;
	role_id: number | null;
	role: string;
	status: string;
	is_local_admin: boolean;
	last_login_at: string | null;
}
interface Role {
	id: number;
	name: string;
}

export default function UsersView() {
	const canView = useRbac(RbacResource.Users, RbacOperation.View);
	const canAssign = useRbac(RbacResource.Users, RbacOperation.Update);
	const canListRoles = useRbac(RbacResource.RBAC, RbacOperation.View);
	const [users, setUsers] = useState<UserRow[]>([]);
	const [roles, setRoles] = useState<Role[]>([]);
	const [query, setQuery] = useState("");

	const load = useCallback(() => {
		gwApi<{ users: UserRow[] }>("GET", "/gw/users")
			.then((b) => setUsers(b.users ?? []))
			.catch((e) => toast.error(e.message));
		if (canListRoles) {
			gwApi<{ roles: Role[] }>("GET", "/governance/rbac/roles")
				.then((b) => setRoles(b.roles ?? []))
				.catch(() => setRoles([]));
		}
	}, [canListRoles]);
	useEffect(() => {
		if (canView) load();
	}, [canView, load]);

	const shown = useMemo(() => {
		const q = query.trim().toLowerCase();
		return users.filter((u) => !q || u.email.toLowerCase().includes(q) || (u.name ?? "").toLowerCase().includes(q));
	}, [users, query]);

	const assign = async (u: UserRow, roleID: string) => {
		try {
			await gwApi("PUT", `/governance/users/${encodeURIComponent(u.id)}/role`, { role_id: Number(roleID) });
			toast.success(`Role updated for ${u.email}`);
			load();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You don't have access to users.</p>;
	}
	return (
		<div className="space-y-4" data-testid="gw-users-view">
			<div className="flex items-center justify-between gap-4">
				<div>
					<h2 className="text-lg font-semibold">Users</h2>
					<p className="text-muted-foreground text-sm">People who have signed in. Roles usually come from your identity provider's mapping rules.</p>
				</div>
				<Input className="max-w-xs" placeholder="Search users" value={query} onChange={(e) => setQuery(e.target.value)} />
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>User</TableHead>
						<TableHead>Role</TableHead>
						<TableHead>Status</TableHead>
						<TableHead>Last sign-in</TableHead>
					</TableRow>
				</TableHeader>
				<TableBody>
					{shown.map((u) => (
						<TableRow key={u.id} data-testid="gw-user-row">
							<TableCell>
								<div className="font-medium">{u.name || u.email}</div>
								{u.name && <div className="text-muted-foreground text-xs">{u.email}</div>}
							</TableCell>
							<TableCell>
								{u.is_local_admin ? (
									<Badge variant="secondary">Administrator (break-glass)</Badge>
								) : canAssign && roles.length > 0 ? (
									<Select value={u.role_id ? String(u.role_id) : ""} onValueChange={(v) => assign(u, v)}>
										<SelectTrigger className="h-8 w-44">
											<SelectValue placeholder="No role" />
										</SelectTrigger>
										<SelectContent>
											{roles.map((r) => (
												<SelectItem key={r.id} value={String(r.id)}>
													{r.name}
												</SelectItem>
											))}
										</SelectContent>
									</Select>
								) : (
									<span>{u.role || <span className="text-muted-foreground">No role</span>}</span>
								)}
							</TableCell>
							<TableCell>
								<Badge variant={u.status === "active" ? "secondary" : "outline"}>{u.status}</Badge>
							</TableCell>
							<TableCell className="text-muted-foreground text-xs">
								{u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "Never"}
							</TableCell>
						</TableRow>
					))}
					{shown.length === 0 && (
						<TableRow>
							<TableCell colSpan={4} className="text-muted-foreground text-center text-sm">
								No users to show.
							</TableCell>
						</TableRow>
					)}
				</TableBody>
			</Table>
		</div>
	);
}
