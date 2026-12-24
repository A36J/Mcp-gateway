// Gives the dashboard's text the gateway's name (decision 7). The core
// dashboard's own catalogs take precedence over enterprise catalogs, so
// instead of shipping replacement catalogs this patches every catalog in the
// shared i18next store as it is loaded. Only the standalone word is replaced,
// so environment variables (BIFROST_*), wire fields (bifrost_config,
// x-bifrost-*) and URLs are left as they are.
import i18n from "i18next";

export const PRODUCT_NAME = "Gateway";

const WORD = /\bBifrost\b/g;

// Text about features the gateway has in another form.
const REPLACED: Record<string, string> = {
	"Configure SCIM provisioning": "Set up single sign-on",
};

// Pages the gateway uses for something else than upstream does, by key:
// words like "Devices" are right elsewhere. In English in every language, as
// the pages themselves are.
const RELABELLED: Record<string, Record<string, Record<string, string>>> = {
	shell: {
		nav: { edgeControl: "Client Apps", devices: "Sessions", edgeSettings: "Client Rules" },
		navDesc: {
			edgeControl: "Desktop app sessions, approvals and rules",
			devices: "Read a conversation's requests and tool calls",
			approvals: "What agents were allowed or refused",
			edgeSettings: "What agents may do on people's computers",
		},
		titles: { edgeDevices: "Sessions", edgeApprovals: "Approvals", edgeSettings: "Client Rules" },
	},
};

type Catalog = { [key: string]: unknown };

export function rebrandText(value: string): string {
	return REPLACED[value] ?? value.replace(WORD, PRODUCT_NAME);
}

function rebrandCatalog(value: unknown): unknown {
	if (typeof value === "string") return rebrandText(value);
	if (Array.isArray(value)) return value.map(rebrandCatalog);
	if (value && typeof value === "object") {
		const out: Catalog = {};
		for (const [k, v] of Object.entries(value as Catalog)) out[k] = rebrandCatalog(v);
		return out;
	}
	return value;
}

function patch(lng: string, ns: string) {
	const bundle = i18n.getResourceBundle(lng, ns) as Catalog | undefined;
	if (!bundle) return;
	// deep + overwrite: the patched strings replace the originals in place.
	i18n.addResourceBundle(lng, ns, rebrandCatalog(bundle) as Catalog, true, true);
	if (RELABELLED[ns]) i18n.addResourceBundle(lng, ns, RELABELLED[ns], true, true);
}

function patchAll() {
	const data = (i18n.store?.data ?? {}) as Record<string, Record<string, unknown>>;
	for (const lng of Object.keys(data)) {
		for (const ns of Object.keys(data[lng] ?? {})) patch(lng, ns);
	}
}

let installed = false;

export function installBrandStrings() {
	if (installed) return;
	installed = true;
	if (i18n.isInitialized) patchAll();
	i18n.on("initialized", patchAll);
	// Lazily loaded catalogs (other languages) are patched as they arrive.
	i18n.on("loaded", (loaded: Record<string, Record<string, boolean>>) => {
		for (const lng of Object.keys(loaded ?? {})) {
			for (const ns of Object.keys(loaded[lng] ?? {})) patch(lng, ns);
		}
	});
}

installBrandStrings();