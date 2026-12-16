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
//
// Barrels (modules that only re-export relative paths, like lib/index.ts)
// are copied verbatim instead, marked with BARREL_MARKER: their relative
// paths then resolve inside gateway/ui, so importing the barrel reaches the
// gateway's own modules. A stub re-exporting the fallback barrel would hand
// out the fallback implementations even where the gateway has its own.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const STUB_MARKER = "gateway-ui-stub";
const BARREL_MARKER = "gateway-ui-barrel";
const barrelHeader = `// ${BARREL_MARKER}: copied from upstream's fallback so its relative paths resolve to gateway/ui. Regenerate with gateway/scripts/ui-stubs.mjs.\n`;

function stripComments(source) {
	return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
}

// isBarrel reports whether a module only re-exports relative paths.
function isBarrel(source) {
	const rest = stripComments(source).replace(/export\s+(type\s+)?(\*|\{[\s\S]*?\})\s+from\s+["']\.{1,2}\/[^"']*["'];?/g, "");
	return rest.trim() === "" && /from\s+["']\./.test(source);
}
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
	// Comments are stripped first so a commented-out "export default" can't
	// produce a re-export that fails to compile.
	const code = source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
	if (/^\s*export\s+default\b/m.test(code) || /export\s*\{[^}]*\bdefault\b[^}]*\}/m.test(code)) {
		lines.push(`export { default } from "${target}";`);
	}
	return lines.join("\n") + "\n";
}

const missing = [];
const drifted = [];
let written = 0;
for (const file of walk(fallbackRoot)) {
	const rel = path.relative(fallbackRoot, file);
	const dest = path.join(gatewayUiRoot, rel);
	const source = fs.readFileSync(file, "utf8");
	const barrel = isBarrel(source);
	if (fs.existsSync(dest)) {
		const current = fs.readFileSync(dest, "utf8");
		// A barrel must be the verbatim copy; a stub of a barrel or a stale
		// copy is regenerated. Hand-written barrels (no marker) are kept.
		const wanted = barrelHeader + source;
		const generated = current.includes(STUB_MARKER) || current.includes(BARREL_MARKER);
		if (!barrel || !generated || current === wanted) continue;
		drifted.push(rel);
		if (checkOnly) continue;
		fs.writeFileSync(dest, wanted);
		written++;
		continue;
	}
	missing.push(rel);
	if (checkOnly) continue;
	fs.mkdirSync(path.dirname(dest), { recursive: true });
	fs.writeFileSync(dest, barrel ? barrelHeader + source : stubFor(rel, source));
	written++;
}

// Stubs whose upstream fallback no longer exists (upstream removed the module).
const stale = [];
for (const file of fs.existsSync(gatewayUiRoot) ? walk(gatewayUiRoot) : []) {
	const rel = path.relative(gatewayUiRoot, file);
	const body = fs.readFileSync(file, "utf8");
	if (!fs.existsSync(path.join(fallbackRoot, rel)) && (body.includes(STUB_MARKER) || body.includes(BARREL_MARKER))) stale.push(rel);
}
if (stale.length > 0) {
	console.error(`gateway/ui has ${stale.length} stub(s) for modules upstream no longer has; delete them:`);
	for (const rel of stale) console.error("  " + rel);
	if (checkOnly) process.exitCode = 1;
}

if (checkOnly) {
	if (drifted.length > 0) {
		console.error(`gateway/ui has ${drifted.length} barrel(s) out of step with upstream's:`);
		for (const rel of drifted) console.error("  " + rel);
		console.error("Run: node gateway/scripts/ui-stubs.mjs");
		process.exitCode = 1;
	}
	if (missing.length > 0) {
		console.error(`gateway/ui is missing ${missing.length} module(s) that upstream's UI expects:`);
		for (const rel of missing) console.error("  " + rel);
		console.error("Run: node gateway/scripts/ui-stubs.mjs");
		process.exit(1);
	}
	if (!process.exitCode) console.log("gateway/ui covers every upstream enterprise UI module.");
} else {
	console.log(`wrote ${written} stub(s) into gateway/ui`);
}
