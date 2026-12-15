#!/usr/bin/env node
// Keeps gateway/ui in step with upstream's enterprise UI contract.
//
// Upstream's dashboard imports enterprise modules through the @enterprise
// alias. Without an enterprise UI it uses ui/app/_fallbacks/enterprise/**.
// gateway/ui must provide a module at every one of those paths with the same
// exports. A path the gateway hasn't implemented yet is a one-line stub that
// re-exports the upstream fallback.
//
//   node gateway/scripts/ui-stubs.mjs           write stubs for missing paths
//   node gateway/scripts/ui-stubs.mjs --check   exit 1 if any path is missing
//
// Files that are already implemented are never overwritten. Stubs are marked
// with STUB_MARKER, so "stub vs implemented" can be listed with grep.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const STUB_MARKER = "gateway-ui-stub";
const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const fallbackRoot = path.join(repoRoot, "ui", "app", "_fallbacks", "enterprise");
const gatewayUiRoot = path.join(repoRoot, "gateway", "ui");
const checkOnly = process.argv.includes("--check");

function walk(dir) {
	const out = [];
	for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
		const full = path.join(dir, entry.name);
		if (entry.isDirectory()) out.push(...walk(full));
		else if (/\.(ts|tsx)$/.test(entry.name)) out.push(full);
	}
	return out;
}

function stubFor(relPath, source) {
	// Imported through the "@" alias (the ui/ root), which resolves the same way
	// in Vite and in tsc whether or not the symlink is preserved.
	const target = "@/app/_fallbacks/enterprise/" + relPath.replace(/\\/g, "/").replace(/\.(ts|tsx)$/, "");
	const lines = [`// ${STUB_MARKER}: re-exports the upstream fallback until the gateway implements this module.`];
	lines.push(`export * from "${target}";`);
	if (/^\s*export\s+default\b/m.test(source) || /export\s*\{[^}]*\bdefault\b[^}]*\}/m.test(source)) {
		lines.push(`export { default } from "${target}";`);
	}
	return lines.join("\n") + "\n";
}

const missing = [];
let written = 0;
for (const file of walk(fallbackRoot)) {
	const rel = path.relative(fallbackRoot, file);
	const dest = path.join(gatewayUiRoot, rel);
	if (fs.existsSync(dest)) continue;
	missing.push(rel);
	if (checkOnly) continue;
	fs.mkdirSync(path.dirname(dest), { recursive: true });
	fs.writeFileSync(dest, stubFor(rel, fs.readFileSync(file, "utf8")));
	written++;
}

if (checkOnly) {
	if (missing.length > 0) {
		console.error(`gateway/ui is missing ${missing.length} module(s) that upstream's UI expects:`);
		for (const rel of missing) console.error("  " + rel);
		console.error("Run: node gateway/scripts/ui-stubs.mjs");
		process.exit(1);
	}
	console.log("gateway/ui covers every upstream enterprise UI module.");
} else {
	console.log(`wrote ${written} stub(s) into gateway/ui`);
}
