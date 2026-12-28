"use client";
import { useState } from "react";

type Api = (path: string, init?: RequestInit) => Promise<any>;
const box = "rounded border px-2 py-1";

export default function Health({ api, caseId }: { api: Api; caseId: string }) {
  const [data, setData] = useState<any>(null);
  const [note, setNote] = useState("");
  const run = (task: () => Promise<void>) => task().catch((e) => setNote(e.message));
  const load = async () => setData(await api(`/cases/${caseId}/sources`));
  const parseAll = () => run(async () => {
    const { queued } = await api(`/cases/${caseId}/parse`, { method: "POST" });
    let p = await api(`/cases/${caseId}/progress`);
    while (p.active > 0) {
      setNote(`Parsing: ${p.active} of ${queued.length} file(s) left…`);
      await new Promise((r) => setTimeout(r, 2000));
      p = await api(`/cases/${caseId}/progress`);
    }
    setNote(`Done. Not parsed: ${p.not_parsed}. ${Object.values(p.errors).join("; ")}`);
    await load();
  });

  return (
    <div className="space-y-2 border-t pt-3">
      <button className={box} onClick={parseAll}>Parse all new files</button>{" "}
      <button className={box} onClick={() => run(load)}>Source health</button>
      {note && <p className="break-all">{note}</p>}
      {data?.items.map((s: any) => {
        const peak = Math.max(1, ...s.rate);
        return (
          <div key={`${s.source_type}|${s.host}`} className="text-xs">
            <p>{s.source_type} · {s.host ?? "host unknown"} · {s.events} events · {s.first} → {s.last}</p>
            <div className="flex h-8 items-end border-b" title={`events per ${data.bucket}`}>
              {s.rate.map((n: number, i: number) => (
                <div key={i} className="flex-1 bg-current" style={{ height: `${(100 * n) / peak}%` }} />
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}
