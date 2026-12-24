// Whether single sign-on is set up, for the dashboard's own views. Same hook
// names and return shapes as the fallback module.
import { gwApi } from "@enterprise/lib/gwApi";
import { useEffect, useState } from "react";

interface Provider {
	enabled: boolean;
	name?: string;
}

// The gateway handles dashboard sign-in itself, always. "sso" keeps the core
// dashboard's own password settings, which would have no effect, out of the
// security page.
export const useGetAuthTypeQuery = (
	_args?: undefined,
	_opts?: { skip?: boolean },
): {
	data: { type: string; provider?: string } | undefined;
	isLoading: boolean;
	isError: boolean;
	error: null;
} => ({ data: { type: "sso" }, isLoading: false, isError: false, error: null });

const CHANGED = "gw-identity-providers-changed";

/** Tells open views that the identity providers changed. */
export function announceProviders() {
	window.dispatchEvent(new Event(CHANGED));
}

export function useGetSCIMProvidersQuery(
	_args?: undefined,
	opts?: { skip?: boolean },
): { data: Provider[] | undefined; isLoading: boolean; isError: boolean; error: null } {
	const skip = !!opts?.skip;
	const [data, setData] = useState<Provider[] | undefined>(undefined);
	const [isError, setError] = useState(false);
	useEffect(() => {
		if (skip) return;
		let live = true;
		const load = () =>
			gwApi<{ providers: Provider[] }>("GET", "/gw/identity-providers")
				.then((b) => {
					if (!live) return;
					setData(b.providers ?? []);
					setError(false);
				})
				.catch(() => live && setError(true));
		void load();
		window.addEventListener(CHANGED, load);
		return () => {
			live = false;
			window.removeEventListener(CHANGED, load);
		};
	}, [skip]);
	return { data, isLoading: !skip && !data && !isError, isError, error: null };
}