// gateway-ui-barrel: copied from upstream's fallback so its relative paths resolve to gateway/ui. Regenerate with gateway/scripts/ui-stubs.mjs.
// Fallback exports for non-enterprise builds
export * from "./apis";
export * from "./slices";

// Export OAuth token management utilities (fallback no-ops)
export {
	REFRESH_TOKEN_ENDPOINT,
	clearOAuthStorage,
	clearUserInfo,
	getAccessToken,
	getRefreshState,
	getRefreshToken,
	getTokenExpiry,
	getUserInfo,
	isTokenExpired,
	setOAuthTokens,
	setRefreshState,
	setUserInfo,
	type UserInfo,
} from "./utils/tokenManager";

// Export base query (fallback passthrough)
export { createBaseQueryWithRefresh } from "./utils/baseQueryWithRefresh";