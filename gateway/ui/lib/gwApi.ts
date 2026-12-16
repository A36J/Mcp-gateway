// Small JSON helper for the gateway's own dashboard views (session cookie;
// the server enforces RBAC and data access on every call).
import { getApiBaseUrl } from "@/lib/utils/port";

export class GwApiError extends Error {
	constructor(
		public status: number,
		message: string,
	) {
		super(message);
	}
}

export async function gwApi<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
	const res = await fetch(`${getApiBaseUrl()}${path}`, {
		method,
		credentials: "include",
		headers: body === undefined ? undefined : { "Content-Type": "application/json" },
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	const text = await res.text();
	let data: unknown = null;
	try {
		data = text ? JSON.parse(text) : null;
	} catch {
		data = null;
	}
	if (!res.ok) {
		const err = (data as { error?: { message?: string; type?: string } | string } | null)?.error;
		const msg = typeof err === "string" ? err : err?.type === "privilege_escalation" ? "That would grant more than you hold." : err?.message;
		throw new GwApiError(res.status, msg || `Request failed (${res.status})`);
	}
	return data as T;
}
