import { useQuery } from "@tanstack/react-query";
import { api } from "../api";
import { ErrorBox } from "./common";

const OUTCOME: Record<string, string> = {
  ok: "text-emerald-700", denied: "text-red-700", error: "text-red-700", tool_error: "text-amber-700",
  upstream_auth_required: "text-amber-700",
};

export function AuditTable({ serverId, limit = 20 }: { serverId?: string; limit?: number }) {
  const q = useQuery({
    queryKey: ["audit", serverId, limit],
    queryFn: () => api.audit({ ...(serverId ? { server_id: serverId } : {}), limit: String(limit) }),
    refetchInterval: 10_000,
  });
  if (q.error) return <ErrorBox error={q.error} />;
  if (!q.data?.items.length) return <p className="text-sm text-slate-500">No tool calls yet.</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead><tr className="text-xs uppercase text-slate-500">
          <th className="pr-2">Time</th><th className="pr-2">User</th>{!serverId && <th className="pr-2">Server</th>}
          <th className="pr-2">Tool</th><th className="pr-2">Outcome</th><th className="pr-2">Latency</th><th>Protocol</th>
        </tr></thead>
        <tbody>
          {q.data.items.map((i) => (
            <tr key={i.id} className="border-t" title={i.error ?? ""}>
              <td className="pr-2 whitespace-nowrap">{new Date(i.at).toLocaleTimeString()}</td>
              <td className="pr-2">{i.user_id}</td>
              {!serverId && <td className="pr-2">{i.server_slug}</td>}
              <td className="pr-2"><code>{i.tool}</code></td>
              <td className={`pr-2 ${OUTCOME[i.outcome] ?? ""}`}>{i.outcome}</td>
              <td className="pr-2">{i.latency_ms} ms</td>
              <td>{i.protocol_version ?? "-"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
