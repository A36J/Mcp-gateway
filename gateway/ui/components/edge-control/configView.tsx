// Client rules: what agents may do on people's own computers. The gateway
// stores the rules; the client app's server fetches and applies them.
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { RbacOperation, RbacResource, useRbac } from "@enterprise/lib/contexts/rbacContext";
import { gwApi } from "@enterprise/lib/gwApi";
import { Plus, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

interface Exception {
	kind: string;
	match: string;
	action: string;
	note?: string;
}
interface Rules {
	version: number;
	updated_at: string | null;
	defaults: Record<string, string>;
	exceptions: Exception[];
}

const KINDS: { id: string; label: string; hint: string; example: string }[] = [
	{ id: "shell", label: "Shell commands", hint: "Any command an agent runs in a terminal.", example: "git push *" },
	{ id: "file_write", label: "File writes", hint: "Creating, changing or deleting files in the project folder.", example: "*.env" },
	{
		id: "outside_project",
		label: "Paths outside the project",
		hint: "Reading or writing files anywhere else on the computer.",
		example: "~/.ssh/*",
	},
];
const ACTIONS = [
	["allow", "Allow"],
	["ask", "Ask the person"],
	["block", "Block"],
];

function Pick(props: { label: string; value: string; options: string[][]; disabled: boolean; onChange: (v: string) => void }) {
	return (
		<Select value={props.value} onValueChange={props.onChange} disabled={props.disabled}>
			<SelectTrigger className="w-52" aria-label={props.label}>
				<SelectValue />
			</SelectTrigger>
			<SelectContent>
				{props.options.map(([v, text]) => (
					<SelectItem key={v} value={v}>
						{text}
					</SelectItem>
				))}
			</SelectContent>
		</Select>
	);
}

export default function ConfigView() {
	const canView = useRbac(RbacResource.EdgeConfig, RbacOperation.View);
	const canEdit = useRbac(RbacResource.EdgeConfig, RbacOperation.Update);
	const [saved, setSaved] = useState<Rules | null>(null);
	const [draft, setDraft] = useState<Rules | null>(null);
	const [saving, setSaving] = useState(false);

	const show = (r: Rules) => {
		setSaved(r);
		setDraft(r);
	};
	const load = useCallback(() => {
		gwApi<Rules>("GET", "/client-rules")
			.then(show)
			.catch((e) => toast.error(e.message));
	}, []);
	useEffect(() => {
		if (canView) load();
	}, [canView, load]);

	const setException = (i: number, patch: Partial<Exception>) =>
		setDraft((d) => (d ? { ...d, exceptions: d.exceptions.map((x, j) => (j === i ? { ...x, ...patch } : x)) } : d));
	const save = async () => {
		if (!draft) return;
		setSaving(true);
		try {
			const { version, defaults, exceptions } = draft;
			show(await gwApi<Rules>("PUT", "/client-rules", { version, defaults, exceptions }));
			toast.success("Rules saved");
		} catch (e) {
			toast.error((e as Error).message);
		} finally {
			setSaving(false);
		}
	};

	if (!canView) {
		return <p className="text-muted-foreground p-6 text-sm">You don't have access to client rules.</p>;
	}
	if (!draft) return null;
	const changed = JSON.stringify(draft) !== JSON.stringify(saved);
	const complete = draft.exceptions.every((x) => x.match.trim());
	return (
		<div className="w-full max-w-5xl space-y-6 p-6" data-testid="gw-client-rules">
			<div>
				<h2 className="text-lg font-semibold">Client rules</h2>
				<p className="text-muted-foreground text-sm">
					What agents may do on people's computers. The rules apply to everyone who uses the desktop app; a person can only make them
					stricter for themselves.
				</p>
			</div>
			<div className="divide-y rounded-md border">
				{KINDS.map((k) => (
					<div key={k.id} className="flex items-center justify-between gap-4 p-4">
						<div>
							<div className="text-sm font-medium">{k.label}</div>
							<div className="text-muted-foreground text-sm">{k.hint}</div>
						</div>
						<Pick
							label={k.label}
							value={draft.defaults[k.id]}
							options={ACTIONS}
							disabled={!canEdit}
							onChange={(v) => setDraft({ ...draft, defaults: { ...draft.defaults, [k.id]: v } })}
						/>
					</div>
				))}
			</div>
			<div className="space-y-2">
				<div className="flex items-end justify-between gap-4">
					<div>
						<h3 className="text-sm font-medium">Exceptions</h3>
						<p className="text-muted-foreground text-sm">
							Commands or paths treated differently. <code>*</code> stands for any text, and the whole command or path must match. If
							several match, the strictest one applies.
						</p>
					</div>
					{canEdit && (
						<Button
							variant="outline"
							size="sm"
							data-testid="gw-client-rules-add"
							onClick={() => setDraft({ ...draft, exceptions: [...draft.exceptions, { kind: "shell", match: "", action: "block" }] })}
						>
							<Plus className="h-4 w-4" /> Add exception
						</Button>
					)}
				</div>
				{draft.exceptions.length === 0 && <p className="text-muted-foreground rounded-md border p-4 text-sm">No exceptions.</p>}
				{draft.exceptions.map((x, i) => (
					<div key={i} className="flex items-center gap-2" data-testid="gw-client-rules-exception">
						<Pick
							label="Kind"
							value={x.kind}
							options={KINDS.map((k) => [k.id, k.label])}
							disabled={!canEdit}
							onChange={(kind) => setException(i, { kind })}
						/>
						<Input
							className="min-w-0 flex-1 font-mono text-sm"
							aria-label="Command or path"
							placeholder={KINDS.find((k) => k.id === x.kind)?.example}
							value={x.match}
							disabled={!canEdit}
							onChange={(e) => setException(i, { match: e.target.value })}
						/>
						<Pick
							label="Action"
							value={x.action}
							options={ACTIONS}
							disabled={!canEdit}
							onChange={(action) => setException(i, { action })}
						/>
						<Input
							className="w-56"
							aria-label="Note"
							placeholder="Note (optional)"
							value={x.note ?? ""}
							disabled={!canEdit}
							onChange={(e) => setException(i, { note: e.target.value })}
						/>
						{canEdit && (
							<Button
								variant="ghost"
								size="icon"
								aria-label="Remove exception"
								onClick={() => setDraft({ ...draft, exceptions: draft.exceptions.filter((_, j) => j !== i) })}
							>
								<Trash2 className="h-4 w-4" />
							</Button>
						)}
					</div>
				))}
			</div>
			<div className="flex items-center justify-between gap-4">
				<p className="text-muted-foreground text-sm">
					{saved?.updated_at ? `Last changed ${new Date(saved.updated_at).toLocaleString()}.` : "These are the starting rules."}
				</p>
				{canEdit && (
					<div className="flex gap-2">
						<Button variant="outline" disabled={saving} onClick={load}>
							{changed ? "Discard changes" : "Reload"}
						</Button>
						<Button onClick={save} disabled={saving || !changed || !complete} data-testid="gw-client-rules-save">
							{saving ? "Saving…" : "Save"}
						</Button>
					</div>
				)}
			</div>
		</div>
	);
}