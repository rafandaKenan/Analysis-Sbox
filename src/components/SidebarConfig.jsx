// src/components/SidebarConfig.jsx
import AffineMatrix8 from "./AffineMatrix8";

function Badge({ children }) {
  return (
    <span className="inline-flex items-center rounded-full border bg-white px-2 py-0.5 text-[11px] font-semibold text-slate-700">
      {children}
    </span>
  );
}

function Stat({ label, value }) {
  return (
    <div className="rounded-xl border bg-white p-3">
      <div className="text-[11px] font-semibold text-slate-500">{label}</div>
      <div className="mt-1 text-sm font-bold text-slate-900">{value}</div>
    </div>
  );
}

export default function SidebarConfig({
  candidates,
  selectedId,
  setSelectedId,
  selected,
}) {
  return (
    <div className="space-y-4">
      {/* Select card */}
      <div className="rounded-2xl border bg-white p-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="text-sm font-bold text-slate-900">
              Select S-box Configuration
            </div>
            <div className="mt-1 text-xs text-slate-500">
              Pilih kandidat dari dataset JSON
            </div>
          </div>
          {selected?.type ? <Badge>{selected.type}</Badge> : null}
        </div>

        <div className="mt-3">
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="w-full rounded-xl border bg-white px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-emerald-200"
          >
            {candidates.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name ? `${c.name}` : `Candidate ${c.id}`} (ID: {c.id})
              </option>
            ))}
          </select>
        </div>

        <div className="mt-3 rounded-xl border bg-slate-50 p-3 text-xs text-slate-600">
          {selected?.name ? (
            <>
              <div className="font-semibold text-slate-700">{selected.name}</div>
              <div className="mt-1">ID: {selected.id}</div>
            </>
          ) : (
            <div>Kandidat terpilih: ID {selected?.id ?? "-"}</div>
          )}
          <div className="mt-2 text-[11px] text-slate-500">
            
          </div>
        </div>

        <div className="mt-3 grid grid-cols-2 gap-3">
          <Stat
            label="Matrix Size"
            value={selected?.matrix ? "8×8" : "—"}
          />
          <Stat
            label="S-box Size"
            value={Array.isArray(selected?.sbox) ? `${selected.sbox.length} bytes` : "—"}
          />
          <Stat
            label="Nonlinearity (NL)"
            value={
              selected?.metrics?.NL === undefined ? "—" : String(selected.metrics.NL)
            }
          />
          <Stat
            label="SAC"
            value={
              selected?.metrics?.SAC === undefined
                ? "—"
                : Number(selected.metrics.SAC).toFixed(6)
            }
          />
        </div>

        {/* <div className="mt-3 grid grid-cols-2 gap-3">
          <button className="rounded-xl bg-slate-900 px-3 py-2 text-sm font-semibold text-white">
            Export CSV (nanti)
          </button>
          <button className="rounded-xl bg-emerald-600 px-3 py-2 text-sm font-semibold text-white">
            Export JSON (nanti)
          </button>
        </div> */}
      </div>

            {/* Affine matrix */}
      <div className="rounded-2xl border bg-white p-4">
        <div className="flex items-center justify-between">
          <div className="text-sm font-bold text-slate-900">
            Affine Transformation Matrix
          </div>
          <Badge>8×8</Badge>
        </div>

        {selected?.matrix ? (
          <>
            <div className="mt-2 text-xs text-slate-500">
              1 = active bit, 0 = inactive bit
            </div>
            <AffineMatrix8 matrix={selected.matrix} />
          </>
        ) : (
          <div className="mt-2 rounded-xl border bg-slate-50 p-3 text-xs text-slate-600">
            Matrix tidak tersedia untuk kandidat ini.
          </div>
        )}
      </div>


      {/* Optimal candidate card (tampilan doang dulu)
      <div className="rounded-2xl border bg-emerald-50 p-4">
        <div className="text-sm font-bold text-emerald-900">
          Optimal Performance Candidate
        </div>
        <div className="mt-2 text-xs text-emerald-800">
          (Tampilan doang dulu) — nanti bisa kita cari kandidat terbaik dari metrics.
        </div>
        <button className="mt-3 w-full rounded-xl bg-emerald-600 px-3 py-2 text-sm font-semibold text-white">
          View Analysis
        </button>
      </div> */}
    </div>
  );
}
