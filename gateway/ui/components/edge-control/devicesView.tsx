// Sessions: the model requests and tool calls of one client session, read
// together. The server applies the caller's data scope to both logs.
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { gwApi } from "@enterprise/lib/gwApi";
import { requestLines } from "@enterprise/lib/transcriptText";
import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";

interface Person {
	id: string;
	name: string;
	email: string;
}
interface Session {
	session_id: string;
	user: Person | null;
	app: string;
	started_at: string;
	last_at: string;
	llm_requests: number;
	tool_calls: number;
	total_tokens: number;
	cost: number;
}
interface Entry {
	id: string;
	type: "llm_request" | "tool_call";
	timestamp: string;
	status: string;
	log: Record<string, unknown>;
}

const PERIODS = [
	["1", "Last 24 hours"],
	["7", "Last 7 days"],
	["30", "Last 30 days"],
	["365", "Last year"],
];
const ANYONE = "__anyone";

const personName = (p: Person | null) => (p ? p.name || p.email || p.id : "Unknown");
const pretty = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v, null, 2));

function errorText(log: Record<string, unknown>): string {
	const d = log.error_details as { error?: { message?: string } } | string | undefined;
	return typeof d === "string" ? d : (d?.error?.message ?? "");
}

function Text({ children }: { children: string }) {
	return <pre className="bg-muted max-h-96 overflow-auto rounded p-2 text-xs break-words whitespace-pre-wrap">{children}</pre>;
}

function EntryCard({ entry }: { entry: Entry }) {
	const { log } = entry;
	const [raw, setRaw] = useState(false);
	const tool = entry.type === "tool_call";
	const problem = errorText(log);
	const lines = tool ? [] : requestLines(log);
	return (
		<li className="space-y-2 border-l-2 pl-4" data-testid="gw-session-entry">
			<div className="flex flex-wrap items-center gap-2 text-sm">
				<span className="font-medium">{tool ? `Tool: ${log.tool_name}` : `Model: ${log.model}`}</span>
				{entry.status !== "success" && <Badge variant="destructive">{entry.status}</Badge>}
				<span className="text-muted-foreground text-xs">{new Date(entry.timestamp).toLocaleTimeString()}</span>
				<Button variant="link" size="sm" className="ml-auto h-auto p-0 text-xs" onClick={() => setRaw(!raw)}>
					{raw ? "Hide full record" : "Full record"}
				</Button>
			</div>
			{lines.map((l, i) => (
				<div key={i} className="space-y-1">
					<div className="text-muted-foreground text-xs capitalize">{l.role}</div>
					<Text>{l.text}</Text>
				</div>
			))}
			{tool && log.arguments != null && (
				<div className="space-y-1">
					<div className="text-muted-foreground text-xs">Arguments</div>
					<Text>{pretty(log.arguments)}</Text>
				</div>
			)}
			{tool && log.result != null && (
				<div className="space-y-1">
					<div className="text-muted-foreground text-xs">Result</div>
					<Text>{pretty(log.result)}</Text>
				</div>
			)}
			{problem && <p className="text-destructive text-sm">{problem}</p>}
			{!tool && lines.length === 0 && !problem && <p className="text-muted-foreground text-sm">No content was logged.</p>}
			{raw && <Text>{pretty(log)}</Text>}
		</li>
	);
}

export default function DevicesView() {
	const canLogs = useRbac(RbacResource.Logs, RbacOperation.View);
	const canTools = useRbac(RbacResource.MCPLogs, RbacOperation.View);
	const canView = canLogs && canTools;
	const [days, setDays] = useState("7");
	const [person, setPerson] = useState(ANYONE);
	const [people, setPeople] = useState<Person[]>([]);
	const [sessions, setSessions] = useState<Session[] | null>(null);
	const [more, setMore] = useState("");
	const [open, setOpen] = useState<Session | null>(null);
	const [entries, setEntries] = useState<Entry[] | null>(null);
	const [moreEntries, setMoreEntries] = useState("");
	// Answers to a question no longer on screen are dropped.
	const listAsk = useRef(0);
	const openAsk = useRef(0);

	const load = useCallback(
		(cursor: string) => {
			const ask = ++listAsk.current;
			const q = new URLSearchParams({ start_time: new Date(Date.now() - Number(days) * 86400_000).toISOString() });
			if (person !== ANYONE) q.set("user_id", person);
			if (cursor) q.set("cursor", cursor);
			gwApi<{ sessions: Session[]; next_cursor: string }>("GET", `/session-transcripts?${q}`)
				.then((b) => {
					if (ask !== listAsk.current) return;
					setSessions((s) => (cursor ? [...(s ?? []), ...b.sessions] : b.sessions));
					setMore(b.next_cursor);
					// The filter offers the people seen so far.
					setPeople((known) => {
						const all = new Map(known.map((p) => [p.id, p]));
						for (const s of b.sessions) if (s.user) all.set(s.user.id, s.user);
						return [...all.values()].sort((a, c) => personName(a).localeCompare(personName(c)));
					});
				})
				.catch((e) => ask === listAsk.current && toast.error(e.message));
		},
		[days, person],
	);
	useEffect(() => {
		if (canView) load("");
	}, [canView, load]);

	const read = (s: Session, cursor: string) => {
		const ask = ++openAsk.current;
		const q = new URLSearchParams();
		if (s.user) q.set("user_id", s.user.id);
		if (cursor) q.set("cursor", cursor);
		setOpen(s);
		if (!cursor) {
			setEntries(null);
			setMoreEntries("");
		}
		gwApi<{ entries: Entry[]; next_cursor: string }>("GET", `/session-transcripts/${encodeURIComponent(s.session_id)}?${q}`)
			.then((b) => {
				if (ask !== openAsk.current) return;
				setEntries((e) => (cursor ? [...(e ?? []), ...b.entries] : b.entries));
				setMoreEntries(b.next_cursor);
			})
			.catch((e) => ask === openAsk.current && toast.error(e.message));
	};

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You need access to both request logs and MCP logs to read sessions.</p>;
	}
	return (
		<div className="w-full space-y-4 p-6" data-testid="gw-sessions">
			<div className="flex flex-wrap items-end justify-between gap-4">
				<div>
					<h2 className="text-lg font-semibold">Sessions</h2>
					<p className="text-muted-foreground text-sm">Each conversation with an agent: its model requests and tool calls in order.</p>
				</div>
				<div className="flex gap-2">
					<Select value={person} onValueChange={setPerson}>
						<SelectTrigger className="w-52" aria-label="Person">
							<SelectValue />
						</SelectTrigger>
						<SelectContent>
							<SelectItem value={ANYONE}>Anyone</SelectItem>
							{people.map((p) => (
								<SelectItem key={p.id} value={p.id}>
									{personName(p)}
								</SelectItem>
							))}
						</SelectContent>
					</Select>
					<Select value={days} onValueChange={setDays}>
						<SelectTrigger className="w-40" aria-label="Period">
							<SelectValue />
						</SelectTrigger>
						<SelectContent>
							{PERIODS.map(([v, text]) => (
								<SelectItem key={v} value={v}>
									{text}
								</SelectItem>
							))}
						</SelectContent>
					</Select>
				</div>
			</div>
			<Table>
				<TableHeader>
					<TableRow>
						<TableHead>Last activity</TableHead>
						<TableHead>Person</TableHead>
						<TableHead>Session</TableHead>
						<TableHead className="text-right">Requests</TableHead>
						<TableHead className="text-right">Tool calls</TableHead>
						<TableHead className="text-right">Tokens</TableHead>
						<TableHead className="text-right">Cost</TableHead>
					</TableRow>
				</TableHeader>
				<TableBody>
					{(sessions ?? []).map((s) => (
						<TableRow
							key={`${s.session_id} ${s.user?.id}`}
							className="cursor-pointer"
							onClick={() => read(s, "")}
							data-testid="gw-session-row"
						>
							<TableCell className="text-muted-foreground text-xs whitespace-nowrap">{new Date(s.last_at).toLocaleString()}</TableCell>
							<TableCell className="text-sm">{personName(s.user)}</TableCell>
							<TableCell className="max-w-72">
								<button type="button" className="block max-w-full truncate font-mono text-xs hover:underline" title={s.session_id}>
									{s.session_id}
								</button>
								{s.app && s.app !== "Other" && <div className="text-muted-foreground text-xs">{s.app}</div>}
							</TableCell>
							<TableCell className="text-right">{s.llm_requests}</TableCell>
							<TableCell className="text-right">{s.tool_calls}</TableCell>
							<TableCell className="text-right">{s.total_tokens.toLocaleString()}</TableCell>
							<TableCell className="text-right">${s.cost.toFixed(4)}</TableCell>
						</TableRow>
					))}
					{sessions?.length === 0 && (
						<TableRow>
							<TableCell colSpan={7} className="text-muted-foreground text-center text-sm">
								No sessions in this period.
							</TableCell>
						</TableRow>
					)}
				</TableBody>
			</Table>
			{more && (
				<Button variant="outline" size="sm" onClick={() => load(more)}>
					Show older sessions
				</Button>
			)}
			<Sheet open={!!open} onOpenChange={(v) => !v && setOpen(null)}>
				<SheetContent className="w-full overflow-y-auto p-6 sm:max-w-3xl" data-testid="gw-session-detail">
					{open && (
						<>
							<SheetHeader>
								<div className="flex min-w-0 flex-col gap-1">
									<SheetTitle>{personName(open.user)}</SheetTitle>
									<SheetDescription className="break-all">
										{new Date(open.started_at).toLocaleString()}, session {open.session_id}
									</SheetDescription>
								</div>
							</SheetHeader>
							<div className="space-y-4">
								{!entries && <p className="text-muted-foreground text-sm">Loading…</p>}
								<ol className="space-y-6">
									{(entries ?? []).map((e) => (
										<EntryCard key={`${e.type} ${e.id}`} entry={e} />
									))}
								</ol>
								{moreEntries && (
									<Button variant="outline" size="sm" onClick={() => read(open, moreEntries)}>
										Show more
									</Button>
								)}
							</div>
						</>
					)}
				</SheetContent>
			</Sheet>
		</div>
	);
}