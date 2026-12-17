// The access profile a team, business unit or customer holds: pick one to
// attach (the group then has no limits of its own) and see its usage.
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { Budget, RateLimit } from "@/lib/types/governance";
import { gwApi } from "@enterprise/lib/gwApi";
import { entityPath, useGetEntityAccessProfileQuery } from "@enterprise/lib/store/apis/accessProfileApi";
import type { AccessProfileEntityKind } from "@enterprise/lib/types/accessProfile";
import { useEffect, useState } from "react";
import { toast } from "sonner";

interface Props {
	entityType: AccessProfileEntityKind;
	entityId: string;
	entityName: string;
	legacyLimits?: { budgets: unknown[]; rateLimit?: unknown };
	canManage: boolean;
	enabled: boolean;
}

interface LimitLine {
	max_limit: number;
	current_usage: number;
	reset_duration: string;
}

const NONE = "__none";

export function EntityAccessProfileField({ entityType, entityId, legacyLimits, canManage, enabled }: Props) {
	const { data, refetch } = useGetEntityAccessProfileQuery({ entityType, entityId }, { skip: !enabled || !entityId });
	const [profiles, setProfiles] = useState<{ id: number; name: string }[]>([]);
	useEffect(() => {
		if (!enabled || !canManage) return;
		gwApi<{ access_profiles: { id: number; name: string }[] }>("GET", "/governance/access-profiles?limit=500")
			.then((b) => setProfiles(b.access_profiles ?? []))
			.catch(() => setProfiles([]));
	}, [enabled, canManage]);
	if (!enabled || !entityId) return null;
	const current = data?.access_profile;
	const hasLegacy = (legacyLimits?.budgets?.length ?? 0) > 0 || !!legacyLimits?.rateLimit;
	const path = `/governance/${entityPath[entityType]}/${encodeURIComponent(entityId)}/access-profile`;
	const change = async (v: string) => {
		try {
			if (v === NONE) await gwApi("DELETE", path);
			else await gwApi("PUT", path, { profile_id: Number(v) });
			toast.success(v === NONE ? "Access profile detached" : "Access profile attached");
			refetch();
		} catch (e) {
			toast.error((e as Error).message);
		}
	};
	return (
		<div className="space-y-1" data-testid="gw-entity-profile">
			<div className="text-sm font-medium">Access profile</div>
			{canManage ? (
				<Select value={current ? String(current.id) : NONE} onValueChange={change} disabled={hasLegacy && !current}>
					<SelectTrigger className="w-64">
						<SelectValue />
					</SelectTrigger>
					<SelectContent>
						<SelectItem value={NONE}>None</SelectItem>
						{profiles.map((p) => (
							<SelectItem key={p.id} value={String(p.id)}>
								{p.name}
							</SelectItem>
						))}
					</SelectContent>
				</Select>
			) : (
				<div className="text-sm">{current?.name ?? "None"}</div>
			)}
			{hasLegacy && !current && (
				<p className="text-muted-foreground text-xs">Remove this group's own budgets and rate limit before attaching a profile.</p>
			)}
		</div>
	);
}

export function EntityUsage({ entityType, entityId, enabled }: Props & { onRemoveLegacyLimits?: () => Promise<void> }) {
	const { data } = useGetEntityAccessProfileQuery({ entityType, entityId }, { skip: !enabled || !entityId });
	const limits = (data as unknown as { limits?: { profile_name: string; budgets: LimitLine[] }[] } | undefined)?.limits ?? [];
	if (!data?.access_profile || limits.length === 0) return null;
	return (
		<div className="space-y-1 text-sm" data-testid="gw-entity-usage">
			{limits.map((l) =>
				l.budgets.map((b, i) => (
					<div key={l.profile_name + i} className="flex justify-between gap-4">
						<span className="text-muted-foreground">
							{l.profile_name} · {b.reset_duration}
						</span>
						<span>
							${b.current_usage.toFixed(2)} / ${b.max_limit.toFixed(2)}
						</span>
					</div>
				)),
			)}
		</div>
	);
}

export interface EntityProfileLimitsView {
	name: string;
	calendarAligned: boolean;
	budgets: Budget[];
	rateLimit?: RateLimit;
}

// Lists show each row's own limits; the entity sheet shows the profile's.
export function useEntityProfileLimits(_entityType: AccessProfileEntityKind, _enabled: boolean): Record<string, EntityProfileLimitsView> {
	return {};
}
