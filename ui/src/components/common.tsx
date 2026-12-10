import { ApiError } from "../api";

export function ErrorBox({ error }: { error: unknown }) {
  const msg = error instanceof ApiError ? `${error.message} (${error.code})` : error instanceof Error ? error.message : String(error);
  return <p role="alert" className="rounded bg-red-50 p-2 text-sm text-red-700">{msg}</p>;
}

export function fmtTime(s: string | null | undefined) {
  if (!s) return "never";
  return new Date(s).toLocaleString();
}

const PIN_COLORS: Record<string, string> = {
  ok: "bg-emerald-100 text-emerald-800", pending: "bg-slate-100 text-slate-600", mismatch: "bg-red-100 text-red-800",
};
export function PinBadge({ status }: { status: string }) {
  return <span className={`badge ${PIN_COLORS[status] ?? ""}`}>sign-in {status}</span>;
}

const SOURCE_COLORS: Record<string, string> = {
  catalog: "bg-indigo-100 text-indigo-800", manual: "bg-slate-100 text-slate-700", detached: "bg-amber-100 text-amber-800",
};
export function SourceBadge({ source }: { source: string }) {
  return <span className={`badge ${SOURCE_COLORS[source] ?? ""}`}>{source}</span>;
}
