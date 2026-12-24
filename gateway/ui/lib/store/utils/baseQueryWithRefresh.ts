// On a 401 the gateway dashboard refreshes the server-side session once (the
// gateway renews it with the identity provider) and retries the request;
// if that fails, the user goes to the login page. The core dashboard skips
// its own 401 redirect in enterprise mode, so this is the only one.
import "../../brandStrings";
import "../../codeEditorAssets";

import type { BaseQueryFn } from "@reduxjs/toolkit/query/react";
import { getSuppressGlobal401 } from "@/lib/store/apis/tempToken";
import { stripBasePath } from "@/lib/utils/basePath";
import { buildLoginHref } from "@/lib/utils/loginGoto";
import { getApiBaseUrl } from "@/lib/utils/port";
import { clearUserInfo, getRefreshState, loadUserInfo, REFRESH_TOKEN_ENDPOINT, setRefreshState } from "./tokenManager";

async function refreshSession(): Promise<boolean> {
	const state = getRefreshState();
	if (state.isRefreshing && state.refreshPromise) return state.refreshPromise;
	const promise = fetch(`${getApiBaseUrl()}${REFRESH_TOKEN_ENDPOINT}`, { method: "POST", credentials: "include" })
		.then((res) => res.ok)
		.catch(() => false)
		.finally(() => setRefreshState(false, null));
	setRefreshState(true, promise);
	return promise;
}

function goToLogin() {
	clearUserInfo();
	if (typeof window === "undefined") return;
	const path = stripBasePath(window.location.pathname);
	if (path.includes("/login")) return;
	window.location.href = buildLoginHref(path + window.location.search);
}

export function createBaseQueryWithRefresh(baseQuery: BaseQueryFn): BaseQueryFn {
	return async (args, api, extraOptions) => {
		let result = await baseQuery(args, api, extraOptions);
		if ((result.error as { status?: number } | undefined)?.status !== 401) {
			if (!result.error) void loadUserInfo();
			return result;
		}
		// Pages that show their own "invalid or expired link" view (temp tokens)
		// handle 401 themselves.
		if (getSuppressGlobal401()) return result;
		if (await refreshSession()) {
			result = await baseQuery(args, api, extraOptions);
			if ((result.error as { status?: number } | undefined)?.status !== 401) return result;
		}
		goToLogin();
		return result;
	};
}
