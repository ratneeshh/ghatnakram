"use client";
import { FormEvent, useState } from "react";
import Timeline from "./timeline";
import Health from "./health";

type Case = { case_id: string; title: string; examiner: string; file_count: number };
type Evidence = { file_id: string; name: string; size_bytes: number; sha256: string; source_type: string };

const TYPES = ["evtx_security", "evtx_system", "sysmon", "auditd", "syslog",
  "cloudtrail", "idp_signin", "zeek", "netflow", "winjson"];
const box = "rounded border px-2 py-1";

export default function Home() {
  const [token, setToken] = useState(""); // kept in memory only
  const [cases, setCases] = useState<Case[]>([]);
  const [open, setOpen] = useState<Case | null>(null);
  const [files, setFiles] = useState<Evidence[]>([]);
  const [message, setMessage] = useState("");

  async function api(path: string, init: RequestInit = {}) {
    const res = await fetch(`/api/v1${path}`, {
      ...init, headers: { ...init.headers, Authorization: `Bearer ${token}` },
    });
    const body = await res.json().catch(() => null);
    if (!res.ok || !body) throw new Error(body?.error?.message ?? `Request failed (${res.status})`);
    return body;
  }

  async function run(task: () => Promise<void>) {
    setMessage("");
    try { await task(); } catch (e) { setMessage((e as Error).message); }
  }

  const loadCases = async () => setCases((await api("/cases?limit=1000")).items);
  const show = (c: Case) => run(async () => {
    setOpen(c);
    setFiles([]);
    setFiles((await api(`/cases/${c.case_id}/files`)).items);
  });

  function createCase(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    run(async () => {
      await api("/cases", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(form))),
      });
      form.reset();
      await loadCases();
    });
  }

  function upload(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    run(async () => {
      setMessage("Uploading…");
      await api(`/cases/${open!.case_id}/files`, { method: "POST", body: new FormData(form) });
      form.reset();
      await show(open!);
      await loadCases();
    });
  }

  const verify = () => run(async () => {
    const r = await api(`/cases/${open!.case_id}/verify`, { method: "POST" });
    setMessage(r.valid ? `Verified ${r.files_checked} file(s). Chain head: ${r.chain_head}`
      : `FAILED: ${r.first_failure}`);
  });

  return (
    <main className="space-y-6">
      <h1 className="text-xl font-bold">Ghatnakram evidence vault</h1>
      <div className="flex gap-2">
        <input className={box} type="password" placeholder="Token" value={token}
          onChange={(e) => { setToken(e.target.value); setOpen(null); setCases([]); }} />
        <button className={box} onClick={() => run(loadCases)}>Load cases</button>
      </div>
      {message && <p className="break-all font-medium">{message}</p>}

      <ul>
        {cases.map((c) => (
          <li key={c.case_id}>
            <button className="underline" onClick={() => show(c)}>{c.title}</button>
            {" "}· {c.examiner} · {c.file_count} file(s)
          </li>
        ))}
      </ul>
      <form className="flex flex-wrap gap-2" onSubmit={createCase}>
        <input className={box} name="title" placeholder="Case title" required />
        <input className={box} name="examiner" placeholder="Examiner" required />
        <button className={box}>Create case</button>
      </form>

      {open && (
        <section className="space-y-3 border-t pt-4">
          <h2 className="font-bold">{open.title}</h2>
          <form key={open.case_id} className="flex flex-wrap gap-2" onSubmit={upload}>
            <input className={box} type="file" name="file" required />
            <select className={box} name="source_type">
              {TYPES.map((t) => <option key={t}>{t}</option>)}
            </select>
            <input className={box} name="host" placeholder="Host (unknown)" />
            <input className={box} name="declared_tz" placeholder="Time zone (unknown)" />
            <input className={box} name="log_year" placeholder="Log year (syslog)" />
            <input className={box} name="acquired_how" placeholder="How obtained (unknown)" />
            <button className={box}>Upload</button>
          </form>
          <button className={box} onClick={verify}>Verify vault</button>
          <ul className="space-y-2">
            {files.map((f) => (
              <li key={f.file_id}>
                {f.name} · {f.source_type} · {f.size_bytes} bytes
                <code className="block break-all text-xs">{f.sha256}</code>
              </li>
            ))}
          </ul>
          <Timeline key={`timeline-${open.case_id}`} api={api} caseId={open.case_id} files={files} />
          <Health key={`health-${open.case_id}`} api={api} caseId={open.case_id} />
        </section>
      )}
    </main>
  );
}
