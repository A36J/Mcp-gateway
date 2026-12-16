// The gateway's RBAC context: the signed-in user's permissions, from
// GET /api/governance/users/me/permissions. The dashboard uses it to show
// only what the user may do; the server enforces the same rules on every
// request, so this is a convenience, never the protection.
import { RbacOperation, RbacResource } from "@/app/_fallbacks/enterprise/lib/contexts/rbacContext";
import { getApiBaseUrl } from "@/lib/utils/port";
import { useLocation } from "@tanstack/react-router";
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

export { RbacOperation, RbacResource };

type Permissions = Record<string, Record<string, boolean>>;

interface RbacContextType {
	isAllowed: (resource: RbacResource, operation: RbacOperation) => boolean;
	permissions: Permissions;
	isLoading: boolean;
	refetch: () => void;
}

const RbacContext = createContext<RbacContextType | null>(null);

// "Read" is the dashboard's older name for View.
function allowed(permissions: Permissions, resource: string, operation: string): boolean {
	const op = operation === RbacOperation.Read ? RbacOperation.View : operation;
	return permissions[resource]?.[op] === true;
}

async function fetchPermissions(): Promise<Permissions | null> {
	try {
		const res = await fetch(`${getApiBaseUrl()}/governance/users/me/permissions`, { credentials: "include" });
		if (!res.ok) {
			return null;
		}
		const body = (await res.json()) as { permissions?: Permissions };
		return body.permissions ?? {};
	} catch {
		return null;
	}
}

export function RbacProvider({ children }: { children: React.ReactNode }) {
	const [permissions, setPermissions] = useState<Permissions | null>(null);
	const [isLoading, setIsLoading] = useState(true);
	const inFlight = useRef<Promise<void> | null>(null);
	const pathname = useLocation({ select: (l) => l.pathname });

	const signedOut = useRef(true);

	const refetch = useCallback(() => {
		if (inFlight.current) {
			return;
		}
		if (signedOut.current) {
			setIsLoading(true); // hold the workspace until we know what to show
		}
		inFlight.current = fetchPermissions()
			.then((p) => {
				signedOut.current = p === null;
				setPermissions(p);
			})
			.finally(() => {
				inFlight.current = null;
				setIsLoading(false);
			});
	}, []);

	// Load once, and again after navigation while signed out (the user has
	// just signed in) so the workspace never renders with no permissions.
	useEffect(() => {
		if (permissions === null) {
			refetch();
		}
	}, [pathname, permissions, refetch]);

	// Role changes made elsewhere show up when the user comes back to the tab.
	useEffect(() => {
		const onFocus = () => refetch();
		window.addEventListener("focus", onFocus);
		return () => window.removeEventListener("focus", onFocus);
	}, [refetch]);

	const value = useMemo<RbacContextType>(
		() => ({
			isAllowed: (resource, operation) => allowed(permissions ?? {}, resource, operation),
			permissions: permissions ?? {},
			isLoading,
			refetch,
		}),
		[permissions, isLoading, refetch],
	);
	return <RbacContext.Provider value={value}>{children}</RbacContext.Provider>;
}

export function useRbac(resource: RbacResource, operation: RbacOperation): boolean {
	const ctx = useContext(RbacContext);
	return ctx ? ctx.isAllowed(resource, operation) : false;
}

export function useRbacContext(): RbacContextType {
	const ctx = useContext(RbacContext);
	if (!ctx) {
		// Outside the provider nothing is allowed.
		return { isAllowed: () => false, permissions: {}, isLoading: false, refetch: () => {} };
	}
	return ctx;
}
