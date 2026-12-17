// Access-profile queries for the dashboard's key and entity views, against
// the gateway's profile API. Same hook names and return shapes as the
// fallback module, so upstream's views use them unchanged.
import type {
	AccessProfileEntityKind,
	GetEntityAccessProfileResponse,
	GetUserAccessProfilesResponse,
	VKCreationPolicyResponse,
} from "@enterprise/lib/types/accessProfile";
import { gwApi } from "@enterprise/lib/gwApi";
import { useCallback, useEffect, useRef, useState } from "react";

interface Query<T> {
	data: T | undefined;
	isLoading: boolean;
	isFetching: boolean;
	isError: boolean;
	error: null;
	refetch: () => void;
}

function useGwQuery<T>(path: string | null, pollingInterval?: number): Query<T> {
	const [data, setData] = useState<T | undefined>(undefined);
	const [isFetching, setFetching] = useState(false);
	const [isError, setError] = useState(false);
	const [tick, setTick] = useState(0);
	const loaded = useRef(false);
	const refetch = useCallback(() => setTick((n) => n + 1), []);
	useEffect(() => {
		if (!path) {
			setData(undefined);
			return;
		}
		let live = true;
		setFetching(true);
		gwApi<T>("GET", path)
			.then((d) => {
				if (live) {
					setData(d);
					setError(false);
				}
			})
			.catch(() => live && setError(true))
			.finally(() => {
				if (live) {
					setFetching(false);
					loaded.current = true;
				}
			});
		return () => {
			live = false;
		};
	}, [path, tick]);
	useEffect(() => {
		if (!path || !pollingInterval) return;
		const id = setInterval(refetch, pollingInterval);
		return () => clearInterval(id);
	}, [path, pollingInterval, refetch]);
	return { data, isLoading: isFetching && !loaded.current, isFetching, isError, error: null, refetch };
}

export const useGetUserAccessProfilesQuery = (userId: string, opts?: { skip?: boolean; pollingInterval?: number }) => {
	const q = useGwQuery<GetUserAccessProfilesResponse>(
		opts?.skip || !userId ? null : `/governance/users/${encodeURIComponent(userId)}/access-profiles`,
		opts?.pollingInterval,
	);
	return { data: q.data, isLoading: q.isLoading, isError: q.isError, error: null };
};

export const useGetMyVKCreationPolicyQuery = (_arg?: void, opts?: { skip?: boolean; refetchOnMountOrArgChange?: boolean }) => {
	const q = useGwQuery<VKCreationPolicyResponse>(opts?.skip ? null : "/governance/users/me/vk-creation-policy");
	return { data: q.data, isLoading: q.isLoading, isError: q.isError, error: null, refetch: q.refetch };
};

const entityPath: Record<AccessProfileEntityKind, string> = {
	team: "teams",
	customer: "customers",
	business_unit: "business-units",
};

export const useGetEntityAccessProfileQuery = (
	arg: { entityType: AccessProfileEntityKind; entityId: string },
	opts?: { skip?: boolean },
) => {
	const path =
		opts?.skip || !arg.entityId ? null : `/governance/${entityPath[arg.entityType]}/${encodeURIComponent(arg.entityId)}/access-profile`;
	const q = useGwQuery<GetEntityAccessProfileResponse>(path);
	// No profile attached reads as no data, as the fallback answers.
	const data = q.data && q.data.access_profile ? q.data : undefined;
	return { data, isLoading: q.isLoading, isFetching: q.isFetching, isError: q.isError, error: null, refetch: q.refetch };
};

export { entityPath };
