// src/components/MetricsGrid.jsx
const METRICS = [
  { key: "NL", label: "Nonlinearity", target: "112" },
  { key: "SAC", label: "SAC", target: "~0.5" },
  { key: "BIC_NL", label: "BIC-NL", target: "112" },
  { key: "BIC_SAC", label: "BIC-SAC", target: "~0.5" },
  { key: "LAP", label: "LAP", target: "lebih kecil lebih baik" },
  { key: "DAP", label: "DAP", target: "lebih kecil lebih baik" },
  { key: "DU", label: "Diff. Uniformity", target: "lebih kecil lebih baik" },
  { key: "AD", label: "Alg. Degree", target: "lebih besar lebih baik" },
  { key: "TO", label: "Transparency", target: "lebih kecil lebih baik" },
  { key: "CI", label: "Corr. Immunity", target: "mendekati 0" },
];

function fmt(v) {
  if (v === null || v === undefined) return "-";
  if (typeof v === "number") {
    // rapi: integer tetap integer, float 6 digit
    if (Number.isInteger(v)) return String(v);
    return v.toFixed(6);
  }
  return String(v);
}

export default function MetricsGrid({ metrics }) {
  return (
    <div className="rounded-xl border bg-white p-4">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-800">Metrics Utama</h3>
        <div className="text-xs text-slate-500">10 metrik</div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {METRICS.map((m) => (
          <div key={m.key} className="rounded-xl border bg-slate-50 p-3">
            <div className="text-[11px] font-semibold text-slate-600">
              {m.label}
            </div>
            <div className="mt-1 text-lg font-bold text-slate-900">
              {fmt(metrics?.[m.key])}
            </div>
            <div className="mt-1 text-[11px] text-slate-500">
              Target: {m.target}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
