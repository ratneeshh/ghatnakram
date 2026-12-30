"use client";
import { useState } from "react";

type Api = (path: string, init?: RequestInit) => Promise<any>;
const box = "rounded border px-2 py-1";
// Show direction-override characters, which attackers use to disguise file names.
const show = (s: unknown) => String(s ?? "").replace(/[\u202a-\u202e\u2066-\u2069]/g,
  (c) => `⟨U+${c.charCodeAt(0).toString(16).toUpperCase()}⟩`);

export default function Timeline({ api, caseId, files }:
  { api: Api; caseId: string; files: { file_id: string; name: string }[] }) {
  const [events, setEvents] = useState<any[]>([]);
  const [host, setHost] = useState("");
  const [mapped, setMapped] = useState(false);
  const [at, setAt] = useState(0);
  const [next, setNext] = useState<string | null>(null);
  const [raw, setRaw] = useState<any>(null);
  const [fix, setFix] = useState<any>(null);
  const [note, setNote] = useState("");

  const run = (task: () => Promise<void>) => task().catch((e) => setNote(e.message));
  const load = (cursor: number) => run(async () => {
    const page = await api(`/cases/${caseId}/events?limit=50&cursor=${cursor}&host=${encodeURIComponent(host)}&mapped=${mapped}`);
    setEvents(page.items); setAt(cursor); setNext(page.next_cursor); setRaw(null);
  });
  const parse = (fileId: string) => run(async () => {
    let job = await api(`/files/${fileId}/parse`, { method: "POST" });
    while (job.state === "running") {
      setNote("Parsing…");
      await new Promise((r) => setTimeout(r, 2000));
      job = await api(`/jobs/${job.job_id}`);
    }
    setNote(job.error ?? `read ${job.read} = mapped ${job.mapped} + unmapped ${job.unmapped} + rejected ${job.rejected}`);
    if (!job.error) await load(0);
  });

  return (
    <div className="space-y-2 border-t pt-3">
      {files.map((f) => (
        <button key={f.file_id} className={box} onClick={() => parse(f.file_id)}>Parse {show(f.name)}</button>
      ))}
      <div className="flex gap-2">
        <input className={box} placeholder="Host (exact)" value={host} onChange={(e) => setHost(e.target.value)} />
        <label className={box}>
          <input type="checkbox" checked={mapped} onChange={(e) => setMapped(e.target.checked)} /> Mapped only
        </label>
        <button className={box} onClick={() => load(0)}>Show timeline</button>
        <button className={box} onClick={() => run(async () => {
          setFix(await api(`/cases/${caseId}/timefix`, { method: "POST" }));
          await load(0);
        })}>Reconcile clocks</button>
        <button className={box} disabled={at === 0} onClick={() => load(Math.max(0, at - 50))}>Previous</button>
        <button className={box} disabled={!next} onClick={() => load(Number(next))}>Next</button>
      </div>
      {note && <p className="break-all">{note}</p>}
      {fix && (
        <div className="rounded border p-2 text-xs">
          <p>Reference: {fix.reference} · conflicts: {fix.conflicts.length}</p>
          {fix.offsets.map((o: any) => (
            <p key={o.clock}>{o.clock}: {o.status}, {o.low_ms ?? "?"} to {o.high_ms ?? "?"} ms, {o.anchors} anchors
              {o.anchor_span_ms !== null && o.anchor_span_ms < 60000 && " · all within a minute, so a steady offset is not established"}</p>
          ))}
          {fix.conflicts.map((c: any, i: number) => <p key={i}>{c.kind}: {c.events.join(", ")}</p>)}
        </div>
      )}
      {raw && (
        <div className="rounded border p-2 text-xs">
          <p>{raw.locator} · SHA-256 {raw.record_sha256}</p>
          <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all">{show(raw.raw)}</pre>
        </div>
      )}
      <table className="w-full text-left text-xs">
        <tbody>
          {events.map((e) => (
            <tr key={e.event_id} className="cursor-pointer border-t align-top"
              onClick={() => run(async () => setRaw(await api(`/events/${e.event_id}/raw`)))}>
              <td className="pr-2">
                {e.time_corrected ? `${e.time_corrected} ±${e.uncertainty_ms} ms` : e.time_utc_uncorrected}
                {e.time_corrected && <span className="block opacity-60">raw {e.time_utc_uncorrected}</span>}
                {e.zone_source === "assumed" && <span className="block font-bold">time zone assumed: may be hours off</span>}
              </td>
              <td className="pr-2">{show(e.host)}</td>
              <td className="pr-2">{e.class_name}{e.status ? ` · ${e.status}` : ""}{e.year_source === "assumed" ? " · year assumed" : ""}</td>
              <td className="break-all"><div className="line-clamp-3">{show(e["process.command_line"] ?? e["process.path"] ?? e["api.operation"] ?? e["dns.query"] ?? e["http.uri"] ?? e["tls.server_name"] ?? e["file.name"] ?? e["file.path"] ?? e["registry.key"] ?? e["service.name"] ?? e.user ?? e["dst.ip"])}</div></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
