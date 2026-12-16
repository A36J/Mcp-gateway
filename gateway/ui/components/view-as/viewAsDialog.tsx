// Start viewing the gateway as another user (read-only). Needs Users:ViewAs;
// the list is the users within the caller's own data.
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { getApiBaseUrl } from "@/lib/utils/port";
import { useEffect, useMemo, useState } from "react";

interface UserRow {
	id: string;
	email: string;
	name: string;
	role: string;
	is_local_admin: boolean;
}

export const useCanViewAs = () => useRbac(RbacResource.Users, RbacOperation.ViewAs);

export default function ViewAsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
	const [users, setUsers] = useState<UserRow[]>([]);
	const [query, setQuery] = useState("");
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);

	useEffect(() => {
		if (!open) return;
		setError("");
		fetch(`${getApiBaseUrl()}/gw/users`, { credentials: "include" })
			.then((r) => (r.ok ? r.json() : { users: [] }))
			.then((b: { users?: UserRow[] }) => setUsers((b.users ?? []).filter((u) => !u.is_local_admin)))
			.catch(() => setUsers([]));
	}, [open]);

	const shown = useMemo(() => {
		const q = query.trim().toLowerCase();
		return users.filter((u) => !q || u.email.toLowerCase().includes(q) || (u.name ?? "").toLowerCase().includes(q));
	}, [users, query]);

	const start = async (id: string) => {
		setBusy(true);
		setError("");
		const res = await fetch(`${getApiBaseUrl()}/gw/view-as`, {
			method: "POST",
			credentials: "include",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ user_id: id }),
		}).catch(() => null);
		setBusy(false);
		if (!res || !res.ok) {
			setError("Couldn't start viewing as that user.");
			return;
		}
		window.location.reload(); // every view reloads as the viewed user
	};

	return (
		<Dialog open={open} onOpenChange={onOpenChange}>
			<DialogContent data-testid="gw-view-as-dialog">
				<DialogHeader>
					<DialogTitle>View as another user</DialogTitle>
					<DialogDescription>See the gateway as they do. Nothing can be changed while viewing.</DialogDescription>
				</DialogHeader>
				<Input placeholder="Search by name or email" value={query} onChange={(e) => setQuery(e.target.value)} />
				<div className="max-h-72 space-y-1 overflow-y-auto">
					{shown.map((u) => (
						<button
							key={u.id}
							type="button"
							disabled={busy}
							onClick={() => start(u.id)}
							className="hover:bg-muted flex w-full items-center justify-between rounded-sm px-2 py-1.5 text-left text-sm"
							data-testid="gw-view-as-user"
						>
							<span>
								<span className="font-medium">{u.name || u.email}</span>
								{u.name && <span className="text-muted-foreground ml-2 text-xs">{u.email}</span>}
							</span>
							<span className="text-muted-foreground text-xs">{u.role || "no role"}</span>
						</button>
					))}
					{shown.length === 0 && <p className="text-muted-foreground px-2 py-4 text-sm">No users to show.</p>}
				</div>
				{error && <p className="text-destructive text-sm">{error}</p>}
				<div className="flex justify-end">
					<Button variant="outline" onClick={() => onOpenChange(false)}>
						Cancel
					</Button>
				</div>
			</DialogContent>
		</Dialog>
	);
}
