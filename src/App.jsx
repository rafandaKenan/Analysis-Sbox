// src/App.jsx
import { useEffect, useMemo, useState } from "react";
import SidebarConfig from "./components/SidebarConfig";
import MetricsGrid from "./components/MetricsGrid";
import SboxMatrix16 from "./components/SboxMatrix16";
import EncryptModule from "./components/EncryptModule";

export default function App() {
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState("");
  const [data, setData] = useState(null);

  const [selectedId, setSelectedId] = useState("");

  useEffect(() => {
    let alive = true;
    async function run() {
      try {
        setLoading(true);
        setErr("");

        const url = import.meta.env.BASE_URL + "sbox_data_full.json";
        const res = await fetch(url);
        if (!res.ok)
          throw new Error("Gagal load " + url + " (HTTP " + res.status + ")");
        const json = await res.json();

        if (!alive) return;
        setData(json);

        const first = json?.candidates?.[0]?.id ?? "";
        setSelectedId(first);
      } catch (e) {
        setErr(e?.message || "Error load data.");
      } finally {
        if (alive) setLoading(false);
      }
    }
    run();
    return () => {
      alive = false;
    };
  }, []);

  const candidates = data?.candidates ?? [];

  const selected = useMemo(() => {
    return candidates.find((c) => String(c.id) === String(selectedId)) || null;
  }, [candidates, selectedId]);

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center px-6">
        <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-8 shadow-sm">
          <div className="animate-pulse space-y-3">
            <div className="h-2 w-3/4 mx-auto rounded bg-slate-200" />
            <div className="h-2 w-1/2 mx-auto rounded bg-slate-200" />
          </div>
          <p className="mt-5 text-center text-sm text-slate-600">
            Memuat dataset kriptografi…
          </p>
        </div>
      </div>
    );
  }

  if (err) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center px-6">
        <div className="w-full max-w-xl rounded-xl border border-slate-200 bg-white p-8 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-900 mb-2">
            Gagal Memuat Data
          </h3>
          <p className="text-sm text-slate-700 leading-relaxed">{err}</p>
          <div className="mt-4 border-t border-slate-100 pt-4">
            <p className="text-xs text-slate-500">
              Pastikan file{" "}
              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono">
                public/sbox_data_full.json
              </span>{" "}
              tersedia.
            </p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 px-4 py-8 sm:px-6 lg:px-8">
      <div className="mx-auto max-w-7xl space-y-6">
        <header className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div className="flex flex-col gap-4 md:flex-row md:items-start md:justify-between">
            <div className="max-w-3xl">
              <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
                S-box Cryptographic Analyzer
              </h1>
              <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                {data?.metadata?.description || "-"}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <span className="rounded-md border border-slate-200 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700">
                {candidates.length} S-boxes
              </span>
              <span className="rounded-md border border-slate-200 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-700">
                10 Metrics
              </span>
            </div>
          </div>
        </header>

        <main className="grid gap-6 lg:grid-cols-12">
          <aside className="lg:col-span-4">
            <SidebarConfig
              candidates={candidates}
              selectedId={selectedId}
              setSelectedId={setSelectedId}
              selected={selected}
            />
          </aside>

          <section className="space-y-6 lg:col-span-8">
            <MetricsGrid metrics={selected?.metrics} />
            <SboxMatrix16 sbox={selected?.sbox} />
          </section>
        </main>

        <EncryptModule selected={selected} selectedId={selectedId} />

        <footer className="pt-8 text-center">
          <p className="text-xs text-slate-400">
            © 2025 S-box Cryptographic Analyzer
          </p>
        </footer>
      </div>
    </div>
  );
}
