// src/components/SboxMatrix16.jsx
export default function SboxMatrix16({ sbox }) {
  if (!Array.isArray(sbox) || sbox.length !== 256) {
    return (
      <div className="rounded-2xl border bg-white p-4 text-sm text-slate-600">
        S-box belum valid (butuh 256 nilai).
      </div>
    );
  }

  const hexHead = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "A", "B", "C", "D", "E", "F"];

  return (
    <div className="rounded-2xl border bg-white p-4">
      <div className="mb-3 flex items-center justify-between">
        <div>
          <div className="text-sm font-bold text-slate-900">
            Substitution Table Visualization (16×16 Matrix)
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Nilai ditampilkan dalam format decimal (0–255)
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-2 rounded-full border bg-white px-2 py-1">
            <span className="h-2 w-2 rounded-full bg-slate-300" />
            Low (0x00)
          </span>
          <span className="inline-flex items-center gap-2 rounded-full border bg-white px-2 py-1">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            High (0xFF)
          </span>
        </div>
      </div>

      <div className="overflow-auto rounded-xl border">
        <table className="min-w-[840px] border-separate border-spacing-0 text-xs">
          <thead className="sticky top-0 bg-white">
            <tr>
              <th className="sticky left-0 z-20 border-b bg-white px-2 py-2 text-left text-slate-500">
                #
              </th>
              {hexHead.map((h) => (
                <th key={h} className="border-b px-2 py-2 text-slate-500">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {Array.from({ length: 16 }).map((_, r) => (
              <tr key={r} className="odd:bg-slate-50/40">
                <td className="sticky left-0 z-10 border-b bg-white px-2 py-2 font-semibold text-slate-600">
                  {hexHead[r]}
                </td>
                {Array.from({ length: 16 }).map((_, c) => {
                  const idx = r * 16 + c;
                  const v = sbox[idx];

                  // heat-ish: cuma background ringan (tanpa chart)
                  const alpha = Math.min(0.22, (v / 255) * 0.22);

                  return (
                    <td
                      key={c}
                      className="border-b px-2 py-2 text-center font-medium text-slate-800"
                      style={{ backgroundColor: `rgba(16, 185, 129, ${alpha})` }} // emerald-500 with alpha
                    >
                      {v}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
