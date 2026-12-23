"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, XCircle, RefreshCw, Info, ChevronDown, ChevronRight, Loader2, Archive, ArchiveRestore } from "lucide-react";
import { ApiError, api, apiList, apiPost } from "@/lib/api";
import { usePagedList } from "@/lib/usePagedList";
import { LoadMore } from "@/components/LoadMore";
import { PageHeader, Panel, Chip, Donut, DistBars } from "@/components/dash";
import { runtimeTypeLabel } from "@/lib/environment";

type RuntimeArtifact = { service: string; sha256: string; registered: boolean; name: string };
type Env = {
  id: string; name: string; type: string; description?: string; archived?: boolean; tier?: string;
  lastSnapshot?: string; running?: RuntimeArtifact[]; drifts?: string[]; shadowChanges?: string[];
};
type MCPConn = { id: string; name: string; transport: string; command?: string };
type Verdict = { compliant: boolean; failed_rules?: string[]; raw_response?: string };
type Check = { loading: boolean; verdict?: Verdict; error?: string };
type Approval = { artifact_sha256: string; approved_by?: string; reason?: string };

// Fides auto-runs this readiness compliance check against each MCP connection.
const DEFAULT_TOOL = "get_pods";
const DEFAULT_RULES = ['.pods[].status == "Ready"', ".pods[].replicas == .pods[].readyReplicas"];

const input = "w-full rounded-md border border-border bg-background px-3 py-2 text-sm font-mono text-foreground";

export default function Environments() {
  const environments = usePagedList<Env>();
  const envs = environments.items;
  const [selected, setSel] = useState("");
  const sel = selected || envs[0]?.id || "";
  const [filter, setFilter] = useState("");
  const [conns, setConns] = useState<MCPConn[]>([]);
  const [checks, setChecks] = useState<Record<string, Check>>({});
  const [verificationDenied, setVerificationDenied] = useState(false);
  const [allow, setAllow] = useState<Approval[]>([]);
  const [advanced, setAdvanced] = useState(false);
  // advanced / manual
  const [server, setServer] = useState(""); const [tool, setTool] = useState("get_pods");
  const [rules, setRules] = useState(DEFAULT_RULES.join("\n"));
  const [verdict, setVerdict] = useState<Verdict | null>(null); const [queryOut, setQueryOut] = useState("");
  const [mName, setMName] = useState(""); const [mTransport, setMTransport] = useState("stdio");
  const [mCommand, setMCommand] = useState(""); const [mUrl, setMUrl] = useState("");
  const [sha, setSha] = useState(""); const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const [showArchived, setShowArchived] = useState(false);
  const [busy, setBusy] = useState("");

  const { load } = environments;
  const filters = new URLSearchParams({ name: filter });
  if (showArchived) filters.set("include_archived", "true");
  const path = `/api/v1/environments?${filters}`;
  useEffect(() => {
    const timer = window.setTimeout(() => load(path), filter ? 200 : 0);
    return () => window.clearTimeout(timer);
  }, [load, path, filter]);

  // Archiving retires an environment from control coverage without deleting it:
  // snapshots, policies and allow-lists stay, and unarchiving puts it back.
  const setArchived = async (id: string, archived: boolean) => {
    setBusy(id);
    try {
      await apiPost(`/api/v1/environments/${id}/${archived ? "archive" : "unarchive"}`, {});
      if (archived && sel === id) setSel("");
      await load(path);
    } catch (x) { setErr(String((x as Error).message || x)); }
    finally { setBusy(""); }
  };

  // Lifecycle tier (production|staging|dev, "" clears it). Set explicitly, never inferred.
  // The PATCH response updates only this row, so paging and the filter stay put.
  const [tierOverrides, setTierOverrides] = useState<Record<string, string>>({});
  const tierOf = (e: Env) => tierOverrides[e.id] ?? e.tier ?? "";
  const setTier = async (id: string, tier: string) => {
    setBusy(id);
    try {
      const updated = await api<{ tier: string }>("PATCH", `/api/v1/environments/${id}`, { tier });
      setTierOverrides((prev) => ({ ...prev, [id]: updated.tier }));
    } catch (x) { setErr(String((x as Error).message || x)); }
    finally { setBusy(""); }
  };

  // On environment change: load connections + allow-list, then AUTO-RUN compliance checks.
  const runChecks = async (id: string, list: MCPConn[]) => {
    for (const c of list) {
      setChecks((m) => ({ ...m, [c.name]: { loading: true } }));
      try {
        const v = await apiPost<Verdict>("/api/v1/environments/mcp/verify", {
          environment_id: id, server_name: c.name, tool_name: DEFAULT_TOOL, arguments: {}, rules: DEFAULT_RULES,
        });
        setChecks((m) => ({ ...m, [c.name]: { loading: false, verdict: v } }));
      } catch (e) {
        if (e instanceof ApiError && e.status === 403) {
          setVerificationDenied(true);
          setChecks({});
          return;
        }
        setChecks((m) => ({ ...m, [c.name]: { loading: false, error: String((e as Error).message || e) } }));
      }
    }
  };

  const loadEnv = (id: string) => {
    setChecks({}); setServer("");
    apiList<MCPConn>(`/api/v1/environments/mcp?environment_id=${id}`).then((c) => {
      const list = c || [];
      setConns(list);
      if (list.length) setServer(list[0].name);
      if (!verificationDenied) runChecks(id, list);
    }).catch(() => setConns([]));
    apiList<Approval>(`/api/v1/environments/${id}/allowlist`).then((a) => setAllow(a || [])).catch(() => setAllow([]));
  };

  useEffect(() => { if (sel) loadEnv(sel); }, [sel]); // eslint-disable-line react-hooks/exhaustive-deps

  const runManualVerify = async () => {
    setErr("");
    try {
      setVerdict(await apiPost<Verdict>("/api/v1/environments/mcp/verify", {
        environment_id: sel, server_name: server, tool_name: tool, arguments: {},
        rules: rules.split("\n").map((s) => s.trim()).filter(Boolean),
      }));
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setVerificationDenied(true);
        setChecks({});
        setVerdict(null);
      } else {
        setErr(String((e as Error).message || e));
      }
    }
  };
  const runQuery = async () => {
    setErr(""); setQueryOut("");
    try {
      const r = await apiPost<{ raw_response?: string }>("/api/v1/environments/mcp/query", { environment_id: sel, server_name: server, tool_name: tool, arguments: {} });
      setQueryOut(typeof r === "string" ? r : (r.raw_response ?? JSON.stringify(r, null, 2)));
    } catch (e) { setErr(String((e as Error).message || e)); }
  };
  const addMcp = async () => {
    setErr("");
    try {
      await apiPost("/api/v1/environments/mcp", { environment_id: sel, name: mName, transport: mTransport, command: mCommand, args: [], env_vars: {}, url: mUrl, auth_header: "" });
      setMName(""); setMCommand(""); setMUrl(""); loadEnv(sel);
    } catch (e) { setErr(String((e as Error).message || e)); }
  };
  const addAllow = async () => {
    setErr("");
    try {
      await apiPost(`/api/v1/environments/${sel}/allowlist`, { artifact_sha256: sha, reason });
      setSha(""); setReason(""); setAllow(await apiList<Approval>(`/api/v1/environments/${sel}/allowlist`));
    } catch (e) { setErr(String((e as Error).message || e)); }
  };

  const overall = conns.map((c) => checks[c.name]?.verdict).filter(Boolean);
  const allCompliant = overall.length > 0 && overall.every((v) => v!.compliant);

  return (
    <div>
      <PageHeader title="Environments" subtitle="Runtime snapshots and compliance checks." />

      <div className="flex flex-col gap-5">
        {/* Fleet overview — derived from the already-fetched envs */}
        {envs.length > 0 && (
          <Panel label="Fleet">
            <div className="flex flex-wrap items-center gap-x-10 gap-y-6">
              <Donut
                value={envs.length ? envs.filter((e) => (e.drifts?.length ?? 0) === 0 && (e.shadowChanges?.length ?? 0) === 0).length / envs.length : 0}
                color="#35C08A"
                sublabel="secure"
              />
              <div className="min-w-[280px] flex-1">
                <div className="mb-3 text-[11px] uppercase tracking-[0.16em] text-muted-foreground">Running workloads</div>
                <DistBars items={envs.map((e) => ({ label: e.name, value: e.running?.length ?? 0 }))} />
              </div>
            </div>
          </Panel>
        )}

        {/* Runtime environments */}
        <Panel label="Runtime Environments" right={<div className="flex items-center gap-3">
          <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />
            Show archived
          </label>
          <input className="w-56 rounded-md border border-border bg-background px-3 py-1.5 text-sm" value={filter} onChange={(e) => { if (!selected && sel) setSel(sel); setFilter(e.target.value); }} placeholder="Filter by name…" />
        </div>}>
          <div className="flex flex-col gap-2">
            {envs.map((e) => {
              const drifts = e.drifts?.length ?? 0, shadows = e.shadowChanges?.length ?? 0, running = e.running?.length ?? 0;
              const secure = drifts === 0 && shadows === 0;
              return (
                <div key={e.id} role="button" tabIndex={0} onClick={() => setSel(e.id)}
                  onKeyDown={(ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); setSel(e.id); } }}
                  className={`cursor-pointer rounded-md border p-3 text-left ${e.archived ? "opacity-60 " : ""}${sel === e.id ? "border-primary/50 bg-primary/5" : "border-border hover:bg-accent/40"}`}>
                  <div className="flex items-start justify-between">
                    <div>
                      <span className="font-semibold">{e.name}</span>
                      <span className="ml-2"><Chip tone="muted">{runtimeTypeLabel(e.type)}</Chip></span>
                      {tierOf(e) && <span className="ml-2"><Chip tone={tierOf(e) === "production" ? "gold" : "muted"}>{tierOf(e)}</Chip></span>}
                      {e.archived && <span className="ml-2"><Chip tone="muted">ARCHIVED</Chip></span>}
                      {e.description && <div className="mt-0.5 text-xs text-muted-foreground">{e.description}</div>}
                    </div>
                    <div className="flex items-center gap-2">
                      {!e.archived && <Chip tone={secure ? "ok" : "warn"}>{secure ? "SECURE" : "DRIFT"}</Chip>}
                      <select
                        aria-label="Tier"
                        value={tierOf(e)}
                        disabled={busy === e.id}
                        onClick={(ev) => ev.stopPropagation()}
                        onKeyDown={(ev) => ev.stopPropagation()}
                        onChange={(ev) => setTier(e.id, ev.target.value)}
                        title="Lifecycle tier (Admin)"
                        className="rounded-md border border-border bg-background px-2 py-1 text-xs text-muted-foreground">
                        <option value="">no tier</option>
                        <option value="production">production</option>
                        <option value="staging">staging</option>
                        <option value="dev">dev</option>
                      </select>
                      <button
                        onClick={(ev) => { ev.stopPropagation(); setArchived(e.id, !e.archived); }}
                        disabled={busy === e.id}
                        title={e.archived ? "Restore into control coverage" : "Retire from control coverage (keeps all evidence)"}
                        className="flex items-center gap-1 rounded-md border border-border px-2 py-1 text-xs text-muted-foreground hover:text-foreground">
                        {busy === e.id ? <Loader2 className="size-3.5 animate-spin" />
                          : e.archived ? <ArchiveRestore className="size-3.5" /> : <Archive className="size-3.5" />}
                        {e.archived ? "Restore" : "Archive"}
                      </button>
                    </div>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-4 text-xs text-muted-foreground">
                    <span><span className="text-foreground">{running}</span> running</span>
                    <span><span className={drifts ? "text-amber-400" : "text-foreground"}>{drifts}</span> drifts</span>
                    <span><span className={shadows ? "text-amber-400" : "text-foreground"}>{shadows}</span> shadows</span>
                    <span>last snapshot: {e.lastSnapshot || "—"}</span>
                  </div>
                </div>
              );
            })}
            {envs.length === 0 && <p className="text-sm text-muted-foreground">{environments.loading ? "Loading…" : "No environments."}</p>}
          </div>
          <LoadMore {...environments} />
          {environments.error && <p role="alert" className="mt-3 text-sm text-red-400">{environments.error}</p>}
        </Panel>

        {/* Automatic MCP compliance */}
        <Panel
          label={<>Live Compliance — {envs.find((e) => e.id === sel)?.name || "…"}</>}
          right={
            <div className="flex items-center gap-3">
              {overall.length > 0 && <Chip tone={allCompliant ? "ok" : "bad"}>{allCompliant ? "ALL COMPLIANT" : "ISSUES FOUND"}</Chip>}
              {!verificationDenied && <button onClick={() => loadEnv(sel)} className="flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-xs"><RefreshCw className="size-3.5" /> Re-run</button>}
            </div>
          }
        >
          <p className="mb-4 flex items-start gap-2 rounded-md bg-muted/50 p-3 text-xs text-muted-foreground">
            <Info className="mt-0.5 size-4 shrink-0 text-primary" />
            {verificationDenied
              ? <span>Live verification requires the Writer or Admin role.</span>
              : <span>Fides checks workload readiness against this environment&apos;s MCP servers.</span>}
          </p>

          {conns.length === 0 ? (
            <p className="text-sm text-muted-foreground">No MCP connections for this environment. Add one under Advanced below.</p>
          ) : (
            <div className="flex flex-col gap-2">
              {conns.map((c) => {
                const ch = checks[c.name];
                return (
                  <div key={c.id} className="rounded-md border border-border p-3">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-2 text-sm font-medium">
                        {ch?.loading ? <Loader2 className="size-4 animate-spin text-muted-foreground" /> : ch?.verdict ? (ch.verdict.compliant ? <CheckCircle2 className="size-4 text-green-400" /> : <XCircle className="size-4 text-red-400" />) : <XCircle className="size-4 text-muted-foreground" />}
                        {c.name} <span className="text-xs font-normal text-muted-foreground">({c.transport})</span>
                      </span>
                      <Chip tone={ch?.loading ? "muted" : ch?.verdict ? (ch.verdict.compliant ? "ok" : "bad") : ch?.error ? "warn" : "muted"}>
                        {ch?.loading ? "checking…" : ch?.verdict ? (ch.verdict.compliant ? "COMPLIANT" : "NON-COMPLIANT") : ch?.error ? "unreachable" : "—"}
                      </Chip>
                    </div>
                    {ch?.verdict && !ch.verdict.compliant && (ch.verdict.failed_rules?.length ?? 0) > 0 && (
                      <div className="mt-1.5 text-xs text-red-400">failed: {ch.verdict.failed_rules!.join("  |  ")}</div>
                    )}
                    {ch?.error && <div className="mt-1.5 text-xs text-muted-foreground">{ch.error}</div>}
                  </div>
                );
              })}
            </div>
          )}
        </Panel>

        {/* Approved artifacts */}
        <Panel label="Approved Artifacts (allow-list)">
          {allow.length > 0 ? (
            <table className="w-full text-left text-xs font-mono">
              <thead className="text-muted-foreground"><tr><th className="py-1">SHA256</th><th>By</th><th>Reason</th></tr></thead>
              <tbody>{allow.map((a, i) => <tr key={i} className="border-t border-border"><td className="py-1 break-all">{a.artifact_sha256}</td><td>{a.approved_by}</td><td>{a.reason}</td></tr>)}</tbody>
            </table>
          ) : <p className="text-sm text-muted-foreground">No approvals.</p>}
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <input className={`${input} w-72`} value={sha} onChange={(e) => setSha(e.target.value)} placeholder="artifact SHA256 to approve" />
            <input className={`${input} w-48`} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="reason" />
            <button onClick={addAllow} className="rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground">Approve</button>
            <a href="/api/v1/environments/export" className="ml-auto rounded-md border border-border px-4 py-2 text-sm">Download Audit Report</a>
          </div>
        </Panel>

        {/* Advanced */}
        <Panel>
          <button onClick={() => setAdvanced((a) => !a)} className="flex w-full items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            {advanced ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />} Advanced — custom check &amp; add connection
          </button>
          {advanced && (
            <div className="mt-4 flex flex-col gap-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="text-sm"><span className="text-muted-foreground">Connection</span>
                  <select className={input} value={server} onChange={(e) => setServer(e.target.value)}>{conns.map((c) => <option key={c.id} value={c.name}>{c.name}</option>)}</select>
                </label>
                <label className="text-sm"><span className="text-muted-foreground">Tool</span><input className={input} value={tool} onChange={(e) => setTool(e.target.value)} /></label>
              </div>
              <label className="text-sm"><span className="text-muted-foreground">Compliance jq rules (one per line)</span><textarea className={`${input} h-24`} value={rules} onChange={(e) => setRules(e.target.value)} /></label>
              <div className="flex gap-2">
                {!verificationDenied && <button onClick={runManualVerify} className="rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground">Verify</button>}
                <button onClick={runQuery} className="rounded-md border border-border px-4 py-2 text-sm">Query State</button>
              </div>
              {verdict && <div className={`text-sm font-semibold ${verdict.compliant ? "text-green-400" : "text-red-400"}`}>{verdict.compliant ? "✅ COMPLIANT" : `❌ NON-COMPLIANT — ${(verdict.failed_rules || []).join(" | ")}`}</div>}
              {queryOut && <pre className="overflow-auto rounded-md border border-border bg-background p-3 text-xs text-foreground">{queryOut}</pre>}
              <div className="border-t border-border pt-4">
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">Add MCP connection</h3>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <input className={input} value={mName} onChange={(e) => setMName(e.target.value)} placeholder="name (aws-sensor)" />
                  <select className={input} value={mTransport} onChange={(e) => setMTransport(e.target.value)}><option value="stdio">stdio</option><option value="http">http</option></select>
                  <input className={input} value={mCommand} onChange={(e) => setMCommand(e.target.value)} placeholder="command (fides-mcp-sensor) — stdio" />
                  <input className={input} value={mUrl} onChange={(e) => setMUrl(e.target.value)} placeholder="url — http" />
                </div>
                <button onClick={addMcp} disabled={!mName} className="mt-3 rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground disabled:opacity-50">Add MCP Server</button>
              </div>
            </div>
          )}
        </Panel>

        {err && <p className="text-sm text-red-400">{err}</p>}
      </div>
    </div>
  );
}
