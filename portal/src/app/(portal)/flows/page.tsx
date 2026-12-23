"use client";

import { useEffect, useState } from "react";
import { ChevronRight, ChevronDown, ShieldCheck, ShieldAlert } from "lucide-react";
import { apiGet, apiPost } from "@/lib/api";
import { usePagedList } from "@/lib/usePagedList";
import { LoadMore } from "@/components/LoadMore";
import { PageHeader, Panel, Chip, DistBars } from "@/components/dash";

type Flow = { id: string; name: string; description?: string; created_at?: string; updated_at?: string; tags?: Record<string, string> | string[] | null };
type Trail = { id: string; name: string; git_commit?: string; git_branch?: string; created_at?: string; attestations: number; compliant: boolean };
type FlowArtifact = { sha256: string; name: string; type?: string; git_commit?: string; created_at?: string; compliant: boolean };
type ChainVerdict = { valid: boolean; count: number; broken_at: number; reason?: string };
type GateEntry = { control: string; name: string; reasons: string[] };
type Approvals = { count: number; human_approvers: number; four_eyes: boolean; approvers: string[] };
type Gate = { approved: boolean; recommendation: string; risk_score: number; risk_level: string; passed: string[]; failed: GateEntry[]; missing_evidence: GateEntry[]; approvals?: Approvals; summary: string };

function tagList(tags: Flow["tags"]): string[] {
  if (!tags) return [];
  if (Array.isArray(tags)) return tags.map(String);
  return Object.entries(tags).map(([k, v]) => `${k}=${v}`);
}

const input = "w-full rounded-md border border-border bg-background px-3 py-2 text-sm font-mono text-foreground";

export default function Flows() {
  const flowList = usePagedList<Flow>();
  const { items: flows, load: loadFlows } = flowList;
  const [ffilter, setFfilter] = useState("");
  const [nName, setNName] = useState(""); const [nDesc, setNDesc] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const trailList = usePagedList<Trail>();
  const artifactList = usePagedList<FlowArtifact>();
  const [trailFlow, setTrailFlow] = useState<string | null>(null);
  const [artifactFlow, setArtifactFlow] = useState<string | null>(null);
  const [trailCounts, setTrailCounts] = useState<Record<string, number>>({});
  const [subtab, setSubtab] = useState<Record<string, "trails" | "artifacts">>({});
  const [chain, setChain] = useState<Record<string, ChainVerdict>>({});
  const [gate, setGate] = useState<Record<string, Gate>>({});
  const [err, setErr] = useState("");
  // Evidence deep-link (?flow=&trail=&attestation_type=): set by the Go
  // redirect routes. flow/trail may each be a UUID or a name (legacy links
  // carry the flow name and the commit SHA), so we match against both.
  const [link, setLink] = useState<{ flow: string; trail: string; att: string } | null>(null);

  // Read the evidence-link params once on mount. window.location is used
  // deliberately: this page is statically exported (output: "export"), and
  // useSearchParams would require a <Suspense> boundary for no gain here.
  //
  // SECURITY: attestation_type is attacker-controlled — the legacy evidence
  // route that forwards it here is public and unvalidated. It is rendered
  // ONLY as a React text node (never dangerouslySetInnerHTML, href, or
  // style), and clamped so an unbounded value cannot wreck the chip layout.
  useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    const flow = p.get("flow");
    const trail = p.get("trail");
    // window is only readable after mount in a statically exported page — same
    // shape as the next-themes hydration guard in Shell.tsx.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (flow || trail) setLink({ flow: flow || "", trail: trail || "", att: (p.get("attestation_type") || "").slice(0, 64) });
  }, []);

  const flowName = link?.flow;
  const flowPath = `/api/v1/flows?name=${encodeURIComponent(ffilter)}`;
  useEffect(() => {
    const timer = window.setTimeout(() => {
      loadFlows(flowPath, !ffilter && flowName ? (item) => item.id === flowName || item.name === flowName : undefined);
    }, ffilter ? 200 : 0);
    return () => window.clearTimeout(timer);
  }, [loadFlows, flowPath, ffilter, flowName]);

  const createFlow = async () => {
    setErr("");
    try { await apiPost("/api/v1/flows", { name: nName, description: nDesc }); setNName(""); setNDesc(""); loadFlows(flowPath); }
    catch (e) { setErr(String((e as Error).message || e)); }
  };

  const loadArtifacts = (id: string) => {
    if (artifactFlow === id) return;
    setArtifactFlow(id);
    artifactList.load(`/api/v1/flows/${id}/artifacts`);
  };

  const toggle = async (id: string, target?: string) => {
    if (expanded === id) { setExpanded(null); return; }
    setExpanded(id);
    if (subtab[id] === "artifacts") loadArtifacts(id);
    if (trailFlow !== id || target) {
      setTrailFlow(id);
      const loaded = await trailList.load(`/api/v1/flows/${id}/trails`, target
        ? (item) => item.id === target || item.name === target || item.git_commit === target
        : undefined);
      if (loaded) setTrailCounts((counts) => ({ ...counts, [id]: loaded.length }));
    }
  };

  // The evidence link resolves by DERIVING what it points at during render,
  // rather than mirroring it into state from an effect. Effects below do only
  // the two things that are genuinely side effects: expanding the flow and
  // scrolling. flow/trail each match by id OR name, because the canonical
  // resolver sends UUIDs and the legacy rescue route sends a flow name and a
  // commit SHA.
  const linkedFlow = link ? flows.find((x) => x.id === link.flow || x.name === link.flow) : undefined;
  const linkedTrails = linkedFlow && trailFlow === linkedFlow.id ? trailList.items : undefined;
  const linkedTrail =
    link && link.trail && linkedTrails
      ? linkedTrails.find((x) => x.id === link.trail || x.name === link.trail || x.git_commit === link.trail) ||
        (link.trail.length >= 7 ? linkedTrails.find((x) => x.git_commit?.startsWith(link.trail)) : undefined)
      : undefined;
  const highlight = linkedTrail?.id ?? null;

  // Only a miss is worth saying out loud, and only once we know it is a miss:
  // before the trails arrive, "not found" would be wrong rather than merely
  // premature. An auditor following a stale link gets a notice, not a blank page.
  let linkNotice = "";
  if (link && !flowList.loading && !flowList.error && !flowList.next && !linkedFlow) {
    linkNotice = "Evidence link: flow not found, or not visible to your account.";
  } else if (link?.trail && linkedTrails && !trailList.loading && !trailList.error && !trailList.next && !linkedTrail) {
    linkNotice = "Evidence link: trail not found, or not visible to your account.";
  }

  // Expand the linked flow through the same toggle() the click path uses, so
  // trail loading stays in one place.
  useEffect(() => {
    // toggle() is the click path's own expand+load; reusing it is the point, and
    // inlining its body here to satisfy the rule would be the worse trade.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (linkedFlow && expanded !== linkedFlow.id) toggle(linkedFlow.id, link?.trail);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [linkedFlow]);

  useEffect(() => {
    if (!highlight) return;
    const id = setTimeout(
      () => document.getElementById(`trail-${highlight}`)?.scrollIntoView({ behavior: "smooth", block: "center" }),
      100,
    );
    return () => clearTimeout(id);
  }, [highlight]);

  const verifyTrail = async (trailId: string) => {
    try {
      const v = await apiGet<ChainVerdict>(`/api/v1/trails/${trailId}/verify-chain`);
      setChain((c) => ({ ...c, [trailId]: v }));
    } catch (e) { setErr(String((e as Error).message || e)); }
  };

  const evalGate = async (trailId: string) => {
    try {
      const g = await apiGet<Gate>(`/api/v1/trails/${trailId}/change-gate`);
      setGate((c) => ({ ...c, [trailId]: g }));
    } catch (e) { setErr(String((e as Error).message || e)); }
  };

  const approveTrail = async (trailId: string) => {
    try {
      await apiPost(`/api/v1/trails/${trailId}/approvals`, { reason: "Approved in the Fides portal" });
      evalGate(trailId);
    } catch (e) { setErr(String((e as Error).message || e)); }
  };

  const withdrawTrail = async (trailId: string) => {
    try {
      await apiPost(`/api/v1/trails/${trailId}/approvals`, { action: "revoke" });
      evalGate(trailId);
    } catch (e) { setErr(String((e as Error).message || e)); }
  };


  const selTrails = expanded === trailFlow ? trailList.items : [];
  const activity = selTrails.length
    ? { header: "Attestations per trail", items: selTrails.map((t) => ({ label: t.name, value: t.attestations })) }
    : { header: "Loaded trails per flow", items: Object.entries(trailCounts).map(([id, count]) => ({ label: flows.find((f) => f.id === id)?.name || id, value: count })) };

  return (
    <div>
      <PageHeader title="Flows &amp; Trails" subtitle="Delivery pipelines and their build trails. Click a flow to see its trails." />

      <div className="flex flex-col gap-5">
        {linkNotice && (
          <div className="rounded-md border border-border bg-card px-3 py-2 text-sm text-muted-foreground">{linkNotice}</div>
        )}
        {activity.items.length > 0 && (
          <Panel label="Activity">
            <div className="mb-3 text-[11px] uppercase tracking-[0.16em] text-muted-foreground">{activity.header}</div>
            <DistBars items={activity.items} />
          </Panel>
        )}
        <Panel label="New Flow">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <input className={input} value={nName} onChange={(e) => setNName(e.target.value)} placeholder="flow name" />
            <input className={input} value={nDesc} onChange={(e) => setNDesc(e.target.value)} placeholder="description" />
            <button onClick={createFlow} disabled={!nName} className="rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground disabled:opacity-50">Create flow</button>
          </div>
        </Panel>

        <Panel label="Flows" right={<input className="w-56 rounded-md border border-border bg-background px-3 py-1.5 text-sm" value={ffilter} onChange={(e) => setFfilter(e.target.value)} placeholder="Filter by name…" />}>
          {flows.length === 0 && <p className="text-sm text-muted-foreground">{flowList.loading ? "Loading…" : "No flows."}</p>}
          <div className="flex flex-col gap-2">
            {flows.map((f) => {
              const open = expanded === f.id;
              const trails = trailFlow === f.id ? trailList.items : undefined;
              const arts = artifactFlow === f.id ? artifactList.items : undefined;
              const tab = subtab[f.id] || "trails";
              return (
                <div key={f.id} className="rounded-md border border-border">
                  <button onClick={() => toggle(f.id)} className="flex w-full items-start justify-between gap-4 p-3 text-left hover:bg-accent/50">
                    <div className="min-w-0">
                      <span className="flex items-center gap-1.5 font-semibold">
                        {open ? <ChevronDown className="size-4 text-muted-foreground" /> : <ChevronRight className="size-4 text-muted-foreground" />}
                        {f.name}
                      </span>
                      {f.description && <div className="mt-0.5 pl-5 text-sm text-muted-foreground">{f.description}</div>}
                      {tagList(f.tags).length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1.5 pl-5">
                          {tagList(f.tags).map((t) => <Chip key={t} tone="muted">{t}</Chip>)}
                        </div>
                      )}
                    </div>
                    <div className="shrink-0 text-right text-xs text-muted-foreground">last change<br />{((f.updated_at || f.created_at) || "").replace("T", " ").slice(0, 19)}</div>
                  </button>

                  {open && (
                    <div className="border-t border-border p-3">
                      <div className="mb-3 flex gap-1">
                        <button onClick={() => setSubtab((s) => ({ ...s, [f.id]: "trails" }))} className={`rounded-md px-3 py-1 text-xs ${tab === "trails" ? "bg-primary/15 text-foreground" : "text-muted-foreground"}`}>Trails</button>
                        <button onClick={() => { setSubtab((s) => ({ ...s, [f.id]: "artifacts" })); loadArtifacts(f.id); }} className={`rounded-md px-3 py-1 text-xs ${tab === "artifacts" ? "bg-primary/15 text-foreground" : "text-muted-foreground"}`}>Artifacts</button>
                      </div>
                      {tab === "artifacts" ? (
                        (!arts || (artifactList.loading && !arts.length)) ? <p className="text-sm text-muted-foreground">Loading artifacts…</p> : arts.length === 0 ? <p className="text-sm text-muted-foreground">No artifacts recorded for this flow.</p> : (
                          <div className="flex flex-col gap-2">
                            {arts.map((a) => (
                              <div key={a.sha256} className="rounded-md border border-border p-3">
                                <div className="flex items-center justify-between gap-3">
                                  <span className="flex items-center gap-1.5 text-sm font-medium">{a.compliant ? <ShieldCheck className="size-4 text-green-400" /> : <ShieldAlert className="size-4 text-red-400" />}{a.name} <span className="text-xs font-normal text-muted-foreground">· {a.type}</span></span>
                                  <span className="font-mono text-xs text-muted-foreground">{a.git_commit ? a.git_commit.slice(0, 10) : ""}</span>
                                </div>
                                <div className="mt-1 break-all font-mono text-xs text-muted-foreground">{a.sha256}</div>
                              </div>
                            ))}
                          </div>
                        )
                      ) : (!trails || (trailList.loading && !trails.length)) ? <p className="text-sm text-muted-foreground">Loading trails…</p> : trails.length === 0 ? (
                        <p className="text-sm text-muted-foreground">No trails recorded for this flow yet.</p>
                      ) : (
                        <div className="flex flex-col gap-2">
                          {trails.map((t) => {
                            const v = chain[t.id];
                            const hl = highlight === t.id;
                            return (
                              <div key={t.id} id={`trail-${t.id}`} className={`rounded-md border p-3 ${hl ? "border-primary bg-primary/5" : "border-border"}`}>
                                <div className="flex flex-wrap items-center justify-between gap-3">
                                  <div className="min-w-0">
                                    <span className="flex items-center gap-1.5 text-sm font-medium">
                                      {t.compliant ? <ShieldCheck className="size-4 text-green-400" /> : <ShieldAlert className="size-4 text-red-400" />}
                                      {t.name}
                                      {hl && <Chip tone="muted">evidence link{link?.att ? `: ${link.att}` : ""}</Chip>}
                                    </span>
                                    <div className="mt-0.5 font-mono text-xs text-muted-foreground">
                                      {t.git_commit ? `${t.git_commit.slice(0, 10)} ` : ""}{t.git_branch ? `· ${t.git_branch} ` : ""}· {t.attestations} attestations · {(t.created_at || "").replace("T", " ").slice(0, 19)}
                                    </div>
                                  </div>
                                  <div className="flex shrink-0 gap-2">
                                    <button onClick={() => evalGate(t.id)} className="rounded-md bg-primary px-3 py-1.5 text-xs font-semibold text-primary-foreground">Change Gate</button>
                                    <button onClick={() => approveTrail(t.id)} className="rounded-md border border-border px-3 py-1.5 text-xs">Approve</button>
                                    <button onClick={() => withdrawTrail(t.id)} className="rounded-md border border-border px-3 py-1.5 text-xs">Withdraw</button>
                                    <button onClick={() => verifyTrail(t.id)} className="rounded-md border border-border px-3 py-1.5 text-xs">Verify chain</button>
                                    <a href={`/api/v1/trails/${t.id}/audit-package`} className="rounded-md border border-border px-3 py-1.5 text-xs">Download audit</a>
                                  </div>
                                </div>
                                {v && (
                                  <div className={`mt-2 text-xs font-medium ${v.valid ? "text-green-400" : "text-red-400"}`}>
                                    {v.valid ? `✅ Tamper-evidence chain valid (${v.count} attestations)` : `❌ Chain broken at #${v.broken_at} — ${v.reason || ""}`}
                                  </div>
                                )}
                                {gate[t.id] && (
                                  <div className="mt-2 rounded-md border border-border bg-background p-2 text-xs">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <Chip tone={gate[t.id].approved ? "ok" : "bad"}>{gate[t.id].approved ? "RECOMMEND APPROVE" : "HOLD"}</Chip>
                                      <Chip tone={gate[t.id].risk_level === "high" ? "bad" : gate[t.id].risk_level === "medium" ? "warn" : "ok"}>risk {gate[t.id].risk_score} · {gate[t.id].risk_level}</Chip>
                                      {gate[t.id].approvals && (
                                        <Chip tone={gate[t.id].approvals!.human_approvers > 0 ? "ok" : "warn"}>
                                          {gate[t.id].approvals!.human_approvers} approval{gate[t.id].approvals!.human_approvers === 1 ? "" : "s"}{gate[t.id].approvals!.four_eyes ? " · four-eyes ✓" : ""}
                                        </Chip>
                                      )}
                                    </div>
                                    <div className="mt-1 text-muted-foreground">{gate[t.id].summary}</div>
                                    {gate[t.id].failed.length > 0 && <div className="mt-1 text-red-400">failed: {gate[t.id].failed.map((f) => f.control).join(", ")}</div>}
                                    {gate[t.id].missing_evidence.length > 0 && <div className="mt-1 text-amber-400">missing: {gate[t.id].missing_evidence.map((f) => f.control).join(", ")}</div>}
                                    {gate[t.id].passed.length > 0 && <div className="mt-1 text-green-400">passed: {gate[t.id].passed.join(", ")}</div>}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                      {tab === "artifacts" && artifactFlow === f.id && <LoadMore {...artifactList} />}
                      {tab === "trails" && trailFlow === f.id && <LoadMore {...trailList} more={async () => {
                        const loaded = await trailList.more();
                        if (loaded) setTrailCounts((counts) => ({ ...counts, [f.id]: (counts[f.id] || 0) + loaded.length }));
                      }} />}
                      {(tab === "artifacts" ? artifactList.error : trailList.error) && (
                        <p role="alert" className="mt-3 text-sm text-red-400">{tab === "artifacts" ? artifactList.error : trailList.error}</p>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          <LoadMore {...flowList} />
          {flowList.error && <p role="alert" className="mt-3 text-sm text-red-400">{flowList.error}</p>}
        </Panel>

        {err && <p className="text-sm text-red-400">{err}</p>}
      </div>
    </div>
  );
}
