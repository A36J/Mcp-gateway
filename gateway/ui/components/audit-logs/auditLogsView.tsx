// Audit logs: signed, chained records of management changes and sign-ins.
// The server limits every query to the events the caller may see.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdownMenu";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getApiBaseUrl } from "@/lib/utils/port";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { gwApi } from "@enterprise/lib/gwApi";
import { Download, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { toast } from "sonner";

interface AuditResource {
	id: string;
	typeURI: string;
	name?: string;
	host?: string;
}
interface FieldChange {
	path: string;
	old?: unknown;
	new?: unknown;
	redacted?: boolean;
}
interface AuditEvent {
	id: string;
	eventTime: string;
	eventName?: string;
	action: string;
	outcome: string;
	severity?: string;
	initiator: AuditResource;
	target: AuditResource;
	reason?: { reasonCode?: string; reasonType?: string; message?: string };
	changes?: { fields?: FieldChange[]; truncated?: boolean } & Record<string, unknown>;
	tags?: string[];
	requestMethod?: string;
	requestPath?: string;
	requestIP?: string;
	requestID?: string;
	authMethod?: string;
	duration: number;
	signature: string;
	seq: number;
}
interface ListResult {
	audit_logs: AuditEvent[];
	total: number;
	page: number;
	total_pages: number;
}
interface FilterData {
	event_names?: string[];
	initiators?: { id: string; name: string }[];
}
interface Verification {
	valid: boolean;
	algorithm?: string;
	key_id?: string;
	reason?: string;
}

const ALL = "__all";
const PAGE_SIZE = 50;
const periods: [string, string][] = [
	[ALL, "All time"],
	["1h", "Last hour"],
	["24h", "Last 24 hours"],
	["7d", "Last 7 days"],
	["30d", "Last 30 days"],
];

function shortValue(v: unknown): string {
	if (v === undefined) return "";
	const s = typeof v === "string" ? v : JSON.stringify(v);
	return s.length > 120 ? s.slice(0, 117) + "…" : s;
}

export default function AuditLogsView() {
	const canView = useRbac(RbacResource.AuditLogs, RbacOperation.View);
	const canDownload = useRbac(RbacResource.AuditLogs, RbacOperation.Download);
	const [result, setResult] = useState<ListResult | null>(null);
	const [filters, setFilters] = useState<FilterData>({});
	const [search, setSearch] = useState("");
	const [appliedSearch, setAppliedSearch] = useState("");
	const [eventName, setEventName] = useState(ALL);
	const [initiator, setInitiator] = useState(ALL);
	const [severity, setSeverity] = useState(ALL);
	const [outcome, setOutcome] = useState(ALL);
	const [period, setPeriod] = useState("7d");
	const [page, setPage] = useState(1);
	const [selected, setSelected] = useState<AuditEvent | null>(null);
	const [verification, setVerification] = useState<Verification | null>(null);

	const query = useMemo(() => {
		const q = new URLSearchParams();
		if (appliedSearch) q.set("search", appliedSearch);
		if (eventName !== ALL) q.set("event_names", JSON.stringify([eventName]));
		if (initiator !== ALL) q.set("initiator_ids", JSON.stringify([initiator]));
		if (severity !== ALL) q.set("severities", JSON.stringify([severity]));
		if (outcome !== ALL) q.set("outcomes", JSON.stringify([outcome]));
		if (period !== ALL) q.set("period", period);
		return q;
	}, [appliedSearch, eventName, initiator, severity, outcome, period]);

	const load = useCallback(() => {
		const q = new URLSearchParams(query);
		q.set("page", String(page));
		q.set("limit", String(PAGE_SIZE));
		gwApi<ListResult>("GET", `/governance/audit-logs?${q}`)
			.then(setResult)
			.catch((e) => toast.error(e.message));
	}, [query, page]);

	useEffect(() => {
		if (canView) load();
	}, [canView, load]);
	useEffect(() => {
		if (!canView) return;
		gwApi<FilterData>("GET", "/governance/audit-logs/filterdata?dimensions=event_names,initiators")
			.then(setFilters)
			.catch(() => setFilters({}));
	}, [canView]);
	useEffect(() => setPage(1), [query]);

	const open = async (ev: AuditEvent) => {
		setVerification(null);
		try {
			const b = await gwApi<{ audit_log: AuditEvent }>("GET", `/governance/audit-logs/${encodeURIComponent(ev.id)}`);
			setSelected(b.audit_log);
		} catch (e) {
			toast.error((e as Error).message);
		}
	};
	const verify = async (ev: AuditEvent) => {
		try {
			setVerification(await gwApi<Verification>("GET", `/governance/audit-logs/${encodeURIComponent(ev.id)}/verify`));
		} catch (e) {
			toast.error((e as Error).message);
		}
	};
	const exportAs = (format: string) => {
		const q = new URLSearchParams(query);
		q.set("format", format);
		const a = document.createElement("a");
		a.href = `${getApiBaseUrl()}/governance/audit-logs/export?${q}`;
		a.rel = "noopener";
		document.body.appendChild(a);
		a.click();
		a.remove();
	};

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You don't have access to audit logs.</p>;
	}
	const events = result?.audit_logs ?? [];
	const fields = selected?.changes?.fields;
	return (
		<div className="w-full space-y-4 p-6" data-testid="gw-audit-view">
			<div className="flex items-start justify-between gap-4">
				<div>
					<h2 className="text-lg font-semibold">Audit logs</h2>
					<p className="text-muted-foreground text-sm">
						Every management change and sign-in, signed and chained so an edited or deleted record is detectable.
					</p>
				</div>
				{canDownload && (
					<DropdownMenu>
						<DropdownMenuTrigger asChild>
							<Button variant="outline" size="sm" data-testid="gw-audit-export">
								<Download className="mr-2 h-4 w-4" />
								Export
							</Button>
						</DropdownMenuTrigger>
						<DropdownMenuContent align="end">
							<DropdownMenuItem onClick={() => exportAs("json")}>JSON</DropdownMenuItem>
							<DropdownMenuItem onClick={() => exportAs("jsonl")}>JSON Lines</DropdownMenuItem>
							<DropdownMenuItem onClick={() => exportAs("syslog")}>Syslog (RFC 5424)</DropdownMenuItem>
						</DropdownMenuContent>
					</DropdownMenu>
				)}
			</div>
			<div className="flex flex-wrap items-center gap-2">
				<form
					onSubmit={(e) => {
						e.preventDefault();
						setAppliedSearch(search.trim());
					}}
				>
					<Input className="w-64" placeholder="Search events" value={search} onChange={(e) => setSearch(e.target.value)} />
				</form>
				<Select value={eventName} onValueChange={setEventName}>
					<SelectTrigger className="h-9 w-52">
						<SelectValue placeholder="Event" />
					</SelectTrigger>
					<SelectContent>
						<SelectItem value={ALL}>All events</SelectItem>
						{(filters.event_names ?? []).map((n) => (
							<SelectItem key={n} value={n}>
								{n}
							</SelectItem>
						))}
					</SelectContent>
				</Select>
				<Select value={initiator} onValueChange={setInitiator}>
					<SelectTrigger className="h-9 w-52">
						<SelectValue placeholder="Initiator" />
					</SelectTrigger>
					<SelectContent>
						<SelectItem value={ALL}>Anyone</SelectItem>
						{(filters.initiators ?? []).map((i) => (
							<SelectItem key={i.id} value={i.id}>
								{i.name}
							</SelectItem>
						))}
					</SelectContent>
				</Select>
				<Select value={severity} onValueChange={setSeverity}>
					<SelectTrigger className="h-9 w-36">
						<SelectValue />
					</SelectTrigger>
					<SelectContent>
						<SelectItem value={ALL}>Any severity</SelectItem>
						<SelectItem value="high">High</SelectItem>
						<SelectItem value="info">Info</SelectItem>
					</SelectContent>
				</Select>
				<Select value={outcome} onValueChange={setOutcome}>
					<SelectTrigger className="h-9 w-36">
						<SelectValue />
					</SelectTrigger>
					<SelectContent>
						<SelectItem value={ALL}>Any outcome</SelectItem>
						<SelectItem value="success">Success</SelectItem>
						<SelectItem value="failure">Failure</SelectItem>
					</SelectContent>
				</Select>
				<Select value={period} onValueChange={setPeriod}>
					<SelectTrigger className="h-9 w-40">
						<SelectValue />
					</SelectTrigger>
					<SelectContent>
						{periods.map(([v, label]) => (
							<SelectItem key={v} value={v}>
								{label}
							</SelectItem>
						))}
					</SelectContent>
				</Select>
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Time</TableHead>
						<TableHead>Event</TableHead>
						<TableHead>Initiator</TableHead>
						<TableHead>Target</TableHead>
						<TableHead>Outcome</TableHead>
					</TableRow>
				</TableHeader>
				<TableBody>
					{events.map((ev) => (
						<TableRow key={ev.id} className="cursor-pointer" onClick={() => open(ev)} data-testid="gw-audit-row">
							<TableCell className="text-muted-foreground text-xs whitespace-nowrap">{new Date(ev.eventTime).toLocaleString()}</TableCell>
							<TableCell>
								<div className="flex items-center gap-2">
									<span className="font-mono text-xs">{ev.eventName || ev.action}</span>
									{ev.severity === "high" && <Badge variant="destructive">high</Badge>}
								</div>
								{ev.requestPath && (
									<div className="text-muted-foreground text-xs">
										{ev.requestMethod} {ev.requestPath}
									</div>
								)}
							</TableCell>
							<TableCell className="text-sm">{ev.initiator.name || ev.initiator.id}</TableCell>
							<TableCell className="text-sm">
								{ev.target.name || ev.target.id}
								<div className="text-muted-foreground text-xs">{ev.target.typeURI.replace(/^gateway\//, "")}</div>
							</TableCell>
							<TableCell>
								<Badge variant={ev.outcome === "success" ? "secondary" : "outline"}>{ev.outcome}</Badge>
							</TableCell>
						</TableRow>
					))}
					{events.length === 0 && (
						<TableRow>
							<TableCell colSpan={5} className="text-muted-foreground text-center text-sm">
								No events match these filters.
							</TableCell>
						</TableRow>
					)}
				</TableBody>
			</Table>
			{result && result.total_pages > 1 && (
				<div className="flex items-center justify-end gap-2 text-sm">
					<span className="text-muted-foreground">
						Page {result.page} of {result.total_pages} ({result.total} events)
					</span>
					<Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>
						Previous
					</Button>
					<Button variant="outline" size="sm" disabled={page >= result.total_pages} onClick={() => setPage(page + 1)}>
						Next
					</Button>
				</div>
			)}
			<Sheet open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
				<SheetContent className="w-full overflow-y-auto sm:max-w-xl" data-testid="gw-audit-detail">
					{selected && (
						<>
							<SheetHeader>
								<div className="flex min-w-0 flex-col gap-1">
									<SheetTitle className="font-mono text-base">{selected.eventName || selected.action}</SheetTitle>
									<SheetDescription>
										{new Date(selected.eventTime).toLocaleString()} · record #{selected.seq}
									</SheetDescription>
								</div>
							</SheetHeader>
							<div className="space-y-4 px-4 pb-6 text-sm">
								<dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1">
									<dt className="text-muted-foreground">Initiator</dt>
									<dd>
										{selected.initiator.name || selected.initiator.id}
										{selected.authMethod && <span className="text-muted-foreground"> via {selected.authMethod}</span>}
									</dd>
									<dt className="text-muted-foreground">Target</dt>
									<dd>
										{selected.target.typeURI.replace(/^gateway\//, "")} {selected.target.name || selected.target.id}
									</dd>
									<dt className="text-muted-foreground">Outcome</dt>
									<dd>
										{selected.outcome}
										{selected.reason?.message && <span className="text-muted-foreground"> ({selected.reason.message})</span>}
									</dd>
									{selected.requestPath && (
										<>
											<dt className="text-muted-foreground">Request</dt>
											<dd className="font-mono text-xs break-all">
												{selected.requestMethod} {selected.requestPath}
											</dd>
										</>
									)}
									{selected.requestIP && (
										<>
											<dt className="text-muted-foreground">IP address</dt>
											<dd>{selected.requestIP}</dd>
										</>
									)}
									{selected.requestID && (
										<>
											<dt className="text-muted-foreground">Request ID</dt>
											<dd className="font-mono text-xs break-all">{selected.requestID}</dd>
										</>
									)}
									{selected.tags && selected.tags.length > 0 && (
										<>
											<dt className="text-muted-foreground">Tags</dt>
											<dd className="flex flex-wrap gap-1">
												{selected.tags.map((t) => (
													<Badge key={t} variant="outline">
														{t}
													</Badge>
												))}
											</dd>
										</>
									)}
								</dl>
								<div>
									<h3 className="mb-2 font-medium">Changes</h3>
									{fields && fields.length > 0 ? (
										<Table>
											<TableHeader>
												<TableRow>
													<TableHead>Field</TableHead>
													<TableHead>Before</TableHead>
													<TableHead>After</TableHead>
												</TableRow>
											</TableHeader>
											<TableBody>
												{fields.map((f) => (
													<TableRow key={f.path}>
														<TableCell className="font-mono text-xs">{f.path}</TableCell>
														<TableCell className="text-xs break-all">{f.redacted ? <em>secret</em> : shortValue(f.old)}</TableCell>
														<TableCell className="text-xs break-all">{f.redacted ? <em>changed</em> : shortValue(f.new)}</TableCell>
													</TableRow>
												))}
											</TableBody>
										</Table>
									) : selected.changes && !fields ? (
										<pre className="bg-muted overflow-x-auto rounded p-2 text-xs">{JSON.stringify(selected.changes, null, 2)}</pre>
									) : (
										<p className="text-muted-foreground">No field changes recorded.</p>
									)}
									{selected.changes?.truncated && <p className="text-muted-foreground mt-1 text-xs">The diff was cut at the size limit.</p>}
								</div>
								<div className="flex items-center gap-3">
									<Button variant="outline" size="sm" onClick={() => verify(selected)} data-testid="gw-audit-verify">
										<ShieldCheck className="mr-2 h-4 w-4" />
										Verify signature
									</Button>
									{verification && (
										<span className={verification.valid ? "text-green-600" : "text-destructive"} data-testid="gw-audit-verify-result">
											{verification.valid ? `Valid (key ${verification.key_id})` : `Invalid: ${verification.reason}`}
										</span>
									)}
								</div>
							</div>
						</>
					)}
				</SheetContent>
			</Sheet>
		</div>
	);
}
