// Session handling for the gateway dashboard. The gateway keeps sessions on
// the server behind an HttpOnly cookie, so the browser never holds a token:
// the token functions are no-ops kept for the dashboard's contract, and the
// user info comes from /api/gw/me.
import { getApiBaseUrl } from "@/lib/utils/port";

export const REFRESH_TOKEN_ENDPOINT = "/scim/oauth/refresh";

export const getAccessToken = async (): Promise<string | null> => null;
export const getRefreshToken = async (): Promise<string | null> => null;
export const getTokenExpiry = (): number | null => null;
export const isTokenExpired = (): boolean => false;
export const setOAuthTokens = async (_accessToken: string, _expiresIn?: number | null) => {};

let refreshState: { isRefreshing: boolean; refreshPromise: Promise<any> | null } = { isRefreshing: false, refreshPromise: null };
export const getRefreshState = () => refreshState;
export const setRefreshState = (refreshing: boolean, promise: Promise<any> | null = null) => {
	refreshState = { isRefreshing: refreshing, refreshPromise: promise };
};

export interface UserInfo {
	sub?: string;
	id?: string;
	name?: string;
	email?: string;
	picture?: string;
	preferred_username?: string;
	given_name?: string;
	family_name?: string;
	role?: string;
}

// Not secret (name, email, role): kept in sessionStorage so the top bar can
// show the user on the first paint of a reload.
const USER_KEY = "gw-user";
let userInfo: UserInfo | null = null;

export const getUserInfo = (): UserInfo | null => {
	if (userInfo) return userInfo;
	if (typeof window === "undefined") return null;
	try {
		const raw = window.sessionStorage.getItem(USER_KEY);
		userInfo = raw ? (JSON.parse(raw) as UserInfo) : null;
	} catch {
		userInfo = null;
	}
	return userInfo;
};

export const setUserInfo = (info: UserInfo) => {
	userInfo = info;
	try {
		window.sessionStorage.setItem(USER_KEY, JSON.stringify(info));
	} catch {
		// storage unavailable: memory only
	}
};

export const clearUserInfo = () => {
	userInfo = null;
	try {
		window.sessionStorage.removeItem(USER_KEY);
	} catch {
		// ignore
	}
};

export const clearOAuthStorage = () => clearUserInfo();

/** Loads the signed-in user from the gateway (once per page load). */
let loading: Promise<UserInfo | null> | null = null;
export function loadUserInfo(): Promise<UserInfo | null> {
	if (loading) return loading;
	loading = fetch(`${getApiBaseUrl()}/gw/me`, { credentials: "include" })
		.then(async (res) => {
			if (!res.ok) return null;
			const me = await res.json();
			const info: UserInfo = { id: me.id, sub: me.id, name: me.name || me.email, email: me.email, role: me.role };
			setUserInfo(info);
			return info;
		})
		.catch(() => null);
	return loading;
}

// Kept for the dashboard's contract; the gateway stores nothing secret in the browser.
export const setSecureItem = async (_key: string, _value: string): Promise<void> => {};
export const getSecureItem = async (_key: string): Promise<string | null> => null;
export const removeSecureItem = (_key: string): void => {};
export const setSecureLocalItem = async (_key: string, _value: string): Promise<void> => {};
export const getSecureLocalItem = async (_key: string): Promise<string | null> => null;
export const removeSecureLocalItem = (_key: string): void => {};
