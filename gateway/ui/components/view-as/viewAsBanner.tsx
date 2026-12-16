// Shown while a session is viewing the gateway as another user.
import { Button } from "@/components/ui/button";
import { getApiBaseUrl } from "@/lib/utils/port";
import { Eye } from "lucide-react";
import { useEffect, useState } from "react";

interface ViewAs {
	id: string;
	email: string;
	name: string;
}

export default function ViewAsBanner() {
	const [viewAs, setViewAs] = useState<ViewAs | null>(null);

	useEffect(() => {
		fetch(`${getApiBaseUrl()}/gw/me`, { credentials: "include" })
			.then((r) => (r.ok ? r.json() : null))
			.then((me: { view_as?: ViewAs } | null) => setViewAs(me?.view_as ?? null))
			.catch(() => setViewAs(null));
	}, []);

	if (!viewAs) return null;
	const stop = async () => {
		await fetch(`${getApiBaseUrl()}/gw/view-as`, { method: "DELETE", credentials: "include" }).catch(() => null);
		window.location.reload();
	};
	return (
		<div className="bg-muted flex items-center gap-2 rounded-sm px-2 py-1 text-xs" data-testid="gw-view-as-banner">
			<Eye className="h-3.5 w-3.5" aria-hidden="true" />
			<span>
				Viewing as <span className="font-medium">{viewAs.name || viewAs.email}</span> (read-only)
			</span>
			<Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={stop} data-testid="gw-view-as-stop">
				Stop
			</Button>
		</div>
	);
}
