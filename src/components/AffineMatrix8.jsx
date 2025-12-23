// src/components/AffineMatrix8.jsx
export default function AffineMatrix8({ matrix }) {
  const ok =
    Array.isArray(matrix) &&
    matrix.length === 8 &&
    matrix.every((row) => Array.isArray(row) && row.length === 8);

  if (!ok) {
    return (
      <div className="rounded-xl border bg-slate-50 p-3 text-xs text-slate-600">
        Matrix tidak valid / tidak tersedia.
      </div>
    );
  }

  return (
    <div className="mt-3 overflow-hidden rounded-xl border bg-white">
      <div className="grid grid-cols-8">
        {matrix.flatMap((row, r) =>
          row.map((v, c) => {
            const one = Number(v) === 1;
            return (
              <div
                key={`${r}-${c}`}
                className={
                  "flex h-10 items-center justify-center border-r border-b text-sm font-bold " +
                  (one
                    ? "bg-indigo-600 text-white"
                    : "bg-white text-slate-300")
                }
              >
                {one ? "1" : "0"}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
