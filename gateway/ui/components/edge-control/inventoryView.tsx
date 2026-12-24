// Approvals and blocks that client apps reported. They are audit log
// records, so reading them follows the audit log's own permission and scope.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { gwApi } from "@enterprise/lib/gwApi";
import { useEffect, useState } from "react";
import { toast } from "sonner";

interface Report {
	id: string;
	eventTime: string;
	eventName: string;
	initiator: { id: string; name?: string };
	target: { typeURI: string; name?: string };
	reason?: { message?: string };
	attachments?: { content?: { time?: string; subject?: string } }[];
}

const DECISIONS: Record<string, string> = {
	"client_action.blocked": "Blocked by a rule",
	"client_action.denied": "Denied by the person",
	"client_action.approved": "Approved by the person",
};
const KINDS: Record<string, string> = {
	"gateway/shell": "Shell command",
	"gateway/file_write": "File write",
	"gateway/outside_project": "Outside the project",
};
const ALL = "__all";
const PAGE_SIZE = 50;

export default function InventoryView() {
	const canView = useRbac(RbacResource.AuditLogs, RbacOperation.View);
	const [decision, setDecision] = useState(ALL);
	const [page, setPage] = useState(1);
	const [result, setResult] = useState<{ audit_logs: Report[]; total_pages: number } | null>(null);

	useEffect(() => {
		if (!canView) return;
		let live = true;
		const names = decision === ALL ? Object.keys(DECISIONS) : [decision];
		const q = new URLSearchParams({ event_names: JSON.stringify(names), page: String(page), limit: String(PAGE_SIZE) });
		gwApi<{ audit_logs: Report[]; total_pages: number }>("GET", `/governance/audit-logs?${q}`)
			.then((r) => live && setResult(r))
			.catch((e) => live && toast.error(e.message));
		return () => {
			live = false;
		};
	}, [canView, decision, page]);

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You need access to audit logs to see approvals and blocks.</p>;
	}
	return (
		<div className="w-full space-y-4 p-6" data-testid="gw-client-approvals">
			<div className="flex items-end justify-between gap-4">
				<div>
					<h2 className="text-lg font-semibold">Approvals and blocks</h2>
					<p className="text-muted-foreground text-sm">
						What agents tried on people's computers and what was decided, as the desktop app's server reported it.
					</p>
				</div>
				<Select
					value={decision}
					onValueChange={(v) => {
						setDecision(v);
						setPage(1);
					}}
				>
					<SelectTrigger className="w-56" aria-label="Decision">
						<SelectValue />
					</SelectTrigger>
					<SelectContent>
						<SelectItem value={ALL}>All decisions</SelectItem>
						{Object.entries(DECISIONS).map(([v, text]) => (
							<SelectItem key={v} value={v}>
								{text}
							</SelectItem>
						))}
					</SelectContent>
				</Select>
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Time</TableHead>
						<TableHead>Person</TableHead>
						<TableHead>Action</TableHead>
						<TableHead>Decision</TableHead>
					</TableRow>
				</TableHeader>
				<TableBody>
					{(result?.audit_logs ?? []).map((r) => {
						const report = r.attachments?.[0]?.content;
						return (
							<TableRow key={r.id} data-testid="gw-client-approval">
								<TableCell className="text-muted-foreground text-xs whitespace-nowrap">
									{new Date(report?.time ?? r.eventTime).toLocaleString()}
								</TableCell>
								<TableCell className="text-sm">{r.initiator.name || r.initiator.id}</TableCell>
								<TableCell className="max-w-xl whitespace-normal">
									<div className="font-mono text-xs break-all">{report?.subject ?? r.target.name}</div>
									<div className="text-muted-foreground text-xs">
										{KINDS[r.target.typeURI] ?? r.target.typeURI}
										{r.reason?.message && `. ${r.reason.message}`}
									</div>
								</TableCell>
								<TableCell>
									<Badge variant={r.eventName === "client_action.approved" ? "secondary" : "outline"}>
										{DECISIONS[r.eventName] ?? r.eventName}
									</Badge>
								</TableCell>
							</TableRow>
						);
					})}
					{result?.audit_logs.length === 0 && (
						<TableRow>
							<TableCell colSpan={4} className="text-muted-foreground text-center text-sm">
								Nothing reported yet.
							</TableCell>
						</TableRow>
					)}
				</TableBody>
			</Table>
			{result && result.total_pages > 1 && (
				<div className="flex items-center justify-end gap-2 text-sm">
					<span className="text-muted-foreground">
						Page {page} of {result.total_pages}
					</span>
					<Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>
						Previous
					</Button>
					<Button variant="outline" size="sm" disabled={page >= result.total_pages} onClick={() => setPage(page + 1)}>
						Next
					</Button>
				</div>
			)}
		</div>
	);
}