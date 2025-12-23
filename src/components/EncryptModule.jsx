// src/components/EncryptModule.jsx
import { useEffect, useMemo, useState } from "react";
import { createAesEcbPkcs7, AES_SBOX_STANDARD } from "../lib/aes_ecb_pkcs7";

function FieldLabel({ children }) {
  return (
    <div className="mb-1.5 text-xs font-semibold text-gray-700">{children}</div>
  );
}

function SmallStatus({ children }) {
  return (
    <div className="mt-3 rounded-md bg-gray-50 px-3 py-2 text-xs text-gray-600 border border-gray-200">
      <span className="font-medium text-gray-700">Status:</span> {children}
    </div>
  );
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// =========================
// ENCRYPTED PNG FORMAT (v2)
// magic(4) + ctLen(4) + mimeLen(2) + mimeBytes + idLen(2) + idBytes + ciphertextBytes
// disimpan ke RGB stream (alpha=255)
// =========================
const MAGIC = new Uint8Array([0x4b, 0x52, 0x49, 0x50]); // "KRIP"

function u32ToBytesLE(n) {
  const b = new Uint8Array(4);
  b[0] = n & 255;
  b[1] = (n >>> 8) & 255;
  b[2] = (n >>> 16) & 255;
  b[3] = (n >>> 24) & 255;
  return b;
}
function bytesToU32LE(b, off) {
  return (
    (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0
  );
}
function u16ToBytesLE(n) {
  const b = new Uint8Array(2);
  b[0] = n & 255;
  b[1] = (n >>> 8) & 255;
  return b;
}
function bytesToU16LE(b, off) {
  return b[off] | (b[off + 1] << 8);
}

function concatBytes(...arrs) {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let p = 0;
  for (const a of arrs) {
    out.set(a, p);
    p += a.length;
  }
  return out;
}

function packToEncryptedPngBytes(cipherBytes, mime, selectedId) {
  const enc = new TextEncoder();
  const mimeBytes = enc.encode(mime || "application/octet-stream");
  const idBytes = enc.encode(String(selectedId || ""));

  if (mimeBytes.length > 65535) throw new Error("MIME terlalu panjang.");
  if (idBytes.length > 65535) throw new Error("Selected ID terlalu panjang.");

  const header = concatBytes(
    MAGIC,
    u32ToBytesLE(cipherBytes.length),
    u16ToBytesLE(mimeBytes.length),
    mimeBytes,
    u16ToBytesLE(idBytes.length),
    idBytes
  );

  const payload = concatBytes(header, cipherBytes);

  // simpan ke RGB stream
  const rgbLen = payload.length;
  const pixels = Math.ceil(rgbLen / 3);
  const side = Math.ceil(Math.sqrt(pixels));
  const w = side;
  const h = side;

  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  const img = ctx.createImageData(w, h);

  let pi = 0;
  for (let i = 0; i < w * h; i++) {
    const r = pi < rgbLen ? payload[pi++] : 0;
    const g = pi < rgbLen ? payload[pi++] : 0;
    const b = pi < rgbLen ? payload[pi++] : 0;

    const off = i * 4;
    img.data[off + 0] = r;
    img.data[off + 1] = g;
    img.data[off + 2] = b;
    img.data[off + 3] = 255;
  }

  ctx.putImageData(img, 0, 0);
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (blob) => {
        if (!blob) return reject(new Error("Gagal buat PNG"));
        blob.arrayBuffer().then((ab) => resolve(new Uint8Array(ab)));
      },
      "image/png",
      1.0
    );
  });
}

async function unpackEncryptedPngToCipherBytes(filePng) {
  const url = URL.createObjectURL(filePng);
  try {
    const imgEl = new Image();
    imgEl.decoding = "async";
    imgEl.src = url;
    await new Promise((res, rej) => {
      imgEl.onload = () => res();
      imgEl.onerror = () => rej(new Error("Gagal load encrypted PNG"));
    });

    const canvas = document.createElement("canvas");
    canvas.width = imgEl.naturalWidth || imgEl.width;
    canvas.height = imgEl.naturalHeight || imgEl.height;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(imgEl, 0, 0);

    const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);

    // ambil RGB stream
    const rgb = new Uint8Array(canvas.width * canvas.height * 3);
    let p = 0;
    for (let i = 0; i < data.length; i += 4) {
      rgb[p++] = data[i + 0];
      rgb[p++] = data[i + 1];
      rgb[p++] = data[i + 2];
    }

    // parse header
    for (let i = 0; i < 4; i++) {
      if (rgb[i] !== MAGIC[i])
        throw new Error("File ini bukan encrypted PNG format KRIP.");
    }

    const ctLen = bytesToU32LE(rgb, 4);

    const mimeLen = bytesToU16LE(rgb, 8);
    let cursor = 10;

    const mimeStart = cursor;
    const mimeEnd = mimeStart + mimeLen;
    if (mimeEnd > rgb.length) throw new Error("Header rusak (mime).");
    const mime = new TextDecoder().decode(rgb.slice(mimeStart, mimeEnd));
    cursor = mimeEnd;

    const idLen = bytesToU16LE(rgb, cursor);
    cursor += 2;
    const idStart = cursor;
    const idEnd = idStart + idLen;
    if (idEnd > rgb.length) throw new Error("Header rusak (selectedId).");
    const selectedId = new TextDecoder().decode(rgb.slice(idStart, idEnd));
    cursor = idEnd;

    const ctStart = cursor;
    const ctEnd = ctStart + ctLen;
    if (ctEnd > rgb.length) throw new Error("Header rusak (cipher length).");

    const cipherBytes = rgb.slice(ctStart, ctEnd);
    return { cipherBytes, mime, selectedId };
  } finally {
    URL.revokeObjectURL(url);
  }
}

export default function EncryptModule({ selected, selectedId }) {
  // AES instance = berdasarkan S-box yang dipilih user
  const aes = useMemo(() => {
    const sbox =
      Array.isArray(selected?.sbox) && selected.sbox.length === 256
        ? selected.sbox
        : AES_SBOX_STANDARD;
    return createAesEcbPkcs7(sbox);
  }, [selectedId, selected?.sbox]);

  const [mode, setMode] = useState("encrypt"); // text mode
  const [key, setKey] = useState("");

  // TEXT
  const [textPlainIn, setTextPlainIn] = useState("");
  const [textHexIn, setTextHexIn] = useState("");
  const [textHexOut, setTextHexOut] = useState("");
  const [textPlainOut, setTextPlainOut] = useState("");
  const [textStatus, setTextStatus] = useState("");

  // IMAGE tabs
  const [imgTab, setImgTab] = useState("encrypt"); // encrypt | decrypt

  // IMAGE ENCRYPT
  const [srcFile, setSrcFile] = useState(null);
  const [srcUrl, setSrcUrl] = useState("");
  const [encUrl, setEncUrl] = useState("");
  const [encPngBytes, setEncPngBytes] = useState(null); // Uint8Array
  const [encStatus, setEncStatus] = useState("");

  // IMAGE DECRYPT
  const [encFile, setEncFile] = useState(null);
  const [encFileUrl, setEncFileUrl] = useState("");
  const [decUrl, setDecUrl] = useState("");
  const [decBlob, setDecBlob] = useState(null);
  const [decStatus, setDecStatus] = useState("");

  const keyOk = key.length === 16;

  // kalau ganti kandidat S-box, reset hasil output biar gak misleading
  useEffect(() => {
    setTextStatus("");
    setTextHexOut("");
    setTextPlainOut("");

    setEncStatus("");
    setEncUrl("");
    setEncPngBytes(null);

    setDecStatus("");
    setDecUrl("");
    setDecBlob(null);
  }, [selectedId]);

  useEffect(() => {
    setTextStatus("");
    setTextPlainOut("");
    setTextHexOut("");
  }, [mode]);

  // preview original image
  useEffect(() => {
    if (!srcFile) return;
    const url = URL.createObjectURL(srcFile);
    setSrcUrl(url);

    setEncUrl("");
    setEncPngBytes(null);
    setEncStatus("");

    return () => URL.revokeObjectURL(url);
  }, [srcFile]);

  // preview encrypted png file (for decrypt tab)
  useEffect(() => {
    if (!encFile) return;
    const url = URL.createObjectURL(encFile);
    setEncFileUrl(url);

    setDecUrl("");
    setDecBlob(null);
    setDecStatus("");

    return () => URL.revokeObjectURL(url);
  }, [encFile]);

  // ================= TEXT actions =================
  function encryptText() {
    try {
      if (!keyOk) throw new Error("Key harus tepat 16 karakter");
      const outHex = aes.encryptAesEcbPkcs7(textPlainIn, key);
      setTextHexOut(outHex);
      setTextStatus(`Encrypt OK (HEX) • S-box: ${selectedId || "AES_STD"}`);
    } catch (e) {
      setTextStatus(e.message || "Encrypt gagal");
    }
  }

  function decryptText() {
    try {
      if (!keyOk) throw new Error("Key harus tepat 16 karakter");
      if (!textHexIn.trim()) throw new Error("Masukkan ciphertext HEX dulu");
      const out = aes.decryptAesEcbPkcs7(textHexIn.trim(), key);
      setTextPlainOut(out);
      setTextStatus(`Decrypt OK • S-box: ${selectedId || "AES_STD"}`);
    } catch (e) {
      setTextStatus(e.message || "Decrypt gagal");
    }
  }

  // ================= IMAGE encrypt =================
  async function doEncryptImage() {
    try {
      if (!keyOk) throw new Error("Key harus tepat 16 karakter");
      if (!srcFile) throw new Error("Upload gambar dulu");

      setEncStatus("Encrypting...");
      setEncUrl("");
      setEncPngBytes(null);

      const pt = new Uint8Array(await srcFile.arrayBuffer());
      const ct = aes.encryptBytesAesEcbPkcs7(pt, key);

      // simpan ciphertext+mime+selectedId di PNG noise
      const pngBytes = await packToEncryptedPngBytes(
        ct,
        srcFile.type || "application/octet-stream",
        selectedId || "AES_STD"
      );

      setEncPngBytes(pngBytes);

      // preview: object url dari blob png
      const blob = new Blob([pngBytes], { type: "image/png" });
      const url = URL.createObjectURL(blob);
      setEncUrl(url);

      setEncStatus(
        `Encrypt OK • S-box: ${selectedId || "AES_STD"} • Cipher bytes: ${
          ct.length
        } (kelipatan 16 ✅)`
      );
    } catch (e) {
      setEncStatus(e.message || "Encrypt image gagal");
    }
  }

  function downloadEncryptedPng() {
    if (!encPngBytes) return;
    const blob = new Blob([encPngBytes], { type: "image/png" });
    const base = srcFile?.name?.replace(/\.[^.]+$/, "") || "image";
    const tag = (selectedId || "AES_STD").replace(/[^\w-]+/g, "_");
    downloadBlob(blob, `encrypted_${tag}_${base}.png`);
  }

  // ================= IMAGE decrypt =================
  async function doDecryptImage() {
    try {
      if (!keyOk) throw new Error("Key harus tepat 16 karakter");
      if (!encFile) throw new Error("Upload encrypted PNG dulu");

      setDecStatus("Decrypting...");
      setDecUrl("");
      setDecBlob(null);

      const {
        cipherBytes,
        mime,
        selectedId: fileId,
      } = await unpackEncryptedPngToCipherBytes(encFile);

      const currentId = String(selectedId || "AES_STD");
      const storedId = String(fileId || "");

      // WAJIB cocok biar gak ketuker K1 vs K2
      if (storedId && storedId !== currentId) {
        throw new Error(
          `S-box tidak cocok. File dibuat dengan "${storedId}", tapi kamu pilih "${currentId}".`
        );
      }

      const pt = aes.decryptBytesAesEcbPkcs7(cipherBytes, key);

      const blob = new Blob([pt], { type: mime || "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      setDecBlob(blob);
      setDecUrl(url);

      setDecStatus(`Decrypt OK • S-box: ${currentId} • Output MIME: ${mime}`);
    } catch (e) {
      setDecStatus(e.message || "Decrypt image gagal");
    }
  }

  function downloadDecrypted() {
    if (!decBlob) return;
    const base = encFile?.name?.replace(/\.[^.]+$/, "") || "decrypted";
    const ext =
      decBlob.type === "image/png"
        ? "png"
        : decBlob.type === "image/jpeg"
        ? "jpg"
        : decBlob.type === "image/webp"
        ? "webp"
        : "bin";
    downloadBlob(decBlob, `decrypted_${base}.${ext}`);
  }

  return (
    <div className="bg-white border border-gray-200 rounded-lg shadow-sm p-6">
      <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h3 className="text-base font-bold text-gray-900">
            AES Encrypt / Decrypt
          </h3>
          <p className="mt-1 text-xs text-gray-600">
            AES-128 ECB + PKCS#7 (manual) • S-box:{" "}
            <span className="font-semibold text-gray-800">
              {selectedId || "AES_STD"}
            </span>
          </p>
        </div>
      </div>

      {/* TEXT MODE BUTTONS */}
      <div className="flex gap-2 mb-6">
        <button
          onClick={() => setMode("encrypt")}
          className={`rounded-md px-4 py-2.5 text-sm font-semibold transition-colors ${
            mode === "encrypt"
              ? "bg-gray-900 text-white shadow-sm"
              : "bg-gray-100 text-gray-700 hover:bg-gray-200 border border-gray-200"
          }`}
        >
          Encrypt
        </button>
        <button
          onClick={() => setMode("decrypt")}
          className={`rounded-md px-4 py-2.5 text-sm font-semibold transition-colors ${
            mode === "decrypt"
              ? "bg-gray-900 text-white shadow-sm"
              : "bg-gray-100 text-gray-700 hover:bg-gray-200 border border-gray-200"
          }`}
        >
          Decrypt
        </button>
      </div>

      {/* KEY */}
      <div className="mb-6 p-4 bg-gray-50 rounded-lg border border-gray-200">
        <FieldLabel>Key (16 karakter / 16 byte)</FieldLabel>
        <input
          className="w-full rounded-md border border-gray-300 bg-white px-3 py-2.5 text-sm font-mono outline-none focus:ring-2 focus:ring-gray-400 focus:border-gray-400 transition-shadow"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder="1234567890ABCDEF"
        />
        <div className="mt-2 text-xs text-gray-600">
          Panjang key:{" "}
          <span
            className={`font-semibold ${
              keyOk ? "text-gray-800" : "text-gray-500"
            }`}
          >
            {key.length}/16
          </span>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* TEXT PANEL */}
        <div className="bg-white border border-gray-200 rounded-lg shadow-sm p-5">
          <div className="mb-4 pb-3 border-b border-gray-200">
            <h4 className="text-sm font-bold text-gray-900">TEXT</h4>
          </div>

          {mode === "encrypt" ? (
            <>
              <div className="mb-4">
                <FieldLabel>Plaintext (input)</FieldLabel>
                <textarea
                  className="h-32 w-full rounded-md border border-gray-300 bg-white p-3 text-sm outline-none focus:ring-2 focus:ring-gray-400 focus:border-gray-400 transition-shadow resize-none"
                  value={textPlainIn}
                  onChange={(e) => setTextPlainIn(e.target.value)}
                  placeholder="Tulis teks yang mau diencrypt..."
                />
              </div>

              <div className="flex flex-wrap gap-2 mb-4">
                <button
                  disabled={!keyOk}
                  onClick={encryptText}
                  className="rounded-md bg-gray-900 px-4 py-2.5 text-sm font-semibold text-white disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-800 transition-colors"
                >
                  Encrypt → HEX
                </button>
                <button
                  disabled={!textHexOut}
                  onClick={() => navigator.clipboard.writeText(textHexOut)}
                  className="rounded-md bg-gray-100 px-4 py-2.5 text-sm font-semibold text-gray-700 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-200 border border-gray-200 transition-colors"
                >
                  Copy HEX
                </button>
              </div>

              <div>
                <FieldLabel>Ciphertext (HEX) — output</FieldLabel>
                <textarea
                  className="h-32 w-full rounded-md border border-gray-300 bg-gray-50 p-3 font-mono text-xs resize-none"
                  value={textHexOut}
                  readOnly
                />
              </div>
              {textStatus && <SmallStatus>{textStatus}</SmallStatus>}
            </>
          ) : (
            <>
              <div className="mb-4">
                <FieldLabel>Ciphertext (HEX) — input decrypt</FieldLabel>
                <textarea
                  className="h-32 w-full rounded-md border border-gray-300 bg-white p-3 font-mono text-xs outline-none focus:ring-2 focus:ring-gray-400 focus:border-gray-400 transition-shadow resize-none"
                  value={textHexIn}
                  onChange={(e) => setTextHexIn(e.target.value)}
                  placeholder="Tempel HEX di sini, lalu klik Decrypt..."
                />
              </div>

              <div className="flex flex-wrap gap-2 mb-4">
                <button
                  disabled={!keyOk}
                  onClick={decryptText}
                  className="rounded-md bg-gray-900 px-4 py-2.5 text-sm font-semibold text-white disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-800 transition-colors"
                >
                  Decrypt HEX → Text
                </button>
                <button
                  disabled={!textPlainOut}
                  onClick={() => navigator.clipboard.writeText(textPlainOut)}
                  className="rounded-md bg-gray-100 px-4 py-2.5 text-sm font-semibold text-gray-700 disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-200 border border-gray-200 transition-colors"
                >
                  Copy Text
                </button>
              </div>

              <div>
                <FieldLabel>Plaintext (hasil decrypt) — output</FieldLabel>
                <textarea
                  className="h-32 w-full rounded-md border border-gray-300 bg-gray-50 p-3 text-sm resize-none"
                  value={textPlainOut}
                  readOnly
                />
              </div>
              {textStatus && <SmallStatus>{textStatus}</SmallStatus>}
            </>
          )}
        </div>

        {/* IMAGE PANEL */}
        <div className="bg-gray-50 border border-gray-200 rounded-lg shadow-sm p-5">
          <div className="mb-4 pb-3 border-b border-gray-200 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <h4 className="text-sm font-bold text-gray-900">IMAGE</h4>
            <div className="flex gap-2">
              <button
                onClick={() => setImgTab("encrypt")}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
                  imgTab === "encrypt"
                    ? "bg-gray-900 text-white shadow-sm"
                    : "bg-white text-gray-700 hover:bg-gray-100 border border-gray-200"
                }`}
              >
                Encrypt Image
              </button>
              <button
                onClick={() => setImgTab("decrypt")}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
                  imgTab === "decrypt"
                    ? "bg-gray-900 text-white shadow-sm"
                    : "bg-white text-gray-700 hover:bg-gray-100 border border-gray-200"
                }`}
              >
                Decrypt Image
              </button>
            </div>
          </div>

          {imgTab === "encrypt" ? (
            <>
              <div className="mb-4">
                <input
                  type="file"
                  accept="image/*"
                  disabled={!keyOk}
                  onChange={(e) => setSrcFile(e.target.files?.[0] || null)}
                  className="block w-full text-sm text-gray-600 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-semibold file:bg-gray-900 file:text-white hover:file:bg-gray-800 file:cursor-pointer disabled:opacity-50"
                />
              </div>

              {srcUrl ? (
                <div className="mb-4 overflow-hidden rounded-lg border border-gray-200 bg-white shadow-sm">
                  <div className="border-b border-gray-200 bg-gray-50 px-3 py-2 text-xs font-semibold text-gray-700">
                    Preview Source (Original)
                  </div>
                  <div className="p-2">
                    <img
                      src={srcUrl}
                      alt="original"
                      className="max-h-48 w-full object-contain rounded"
                    />
                  </div>
                </div>
              ) : (
                <div className="mb-4 rounded-lg border border-gray-200 bg-white p-4 text-center text-xs text-gray-500">
                  Upload gambar dulu.
                </div>
              )}

              {encUrl ? (
                <div className="mb-4 overflow-hidden rounded-lg border border-gray-200 bg-white shadow-sm">
                  <div className="border-b border-gray-200 bg-gray-50 px-3 py-2 text-xs font-semibold text-gray-700">
                    Encrypted Result (PNG berisi ciphertext)
                  </div>
                  <div className="p-2">
                    <img
                      src={encUrl}
                      alt="encrypted"
                      className="max-h-48 w-full object-contain rounded"
                    />
                  </div>
                </div>
              ) : (
                <div className="mb-4 rounded-lg border border-gray-200 bg-white p-4 text-center text-xs text-gray-500">
                  Klik Encrypt Image untuk menghasilkan encrypted image.
                </div>
              )}

              <div className="flex flex-wrap gap-2 mb-3">
                <button
                  disabled={!srcFile || !keyOk}
                  onClick={doEncryptImage}
                  className="rounded-md bg-gray-900 px-4 py-2.5 text-sm font-semibold text-white disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-800 transition-colors"
                >
                  Encrypt Image
                </button>
                <button
                  disabled={!encPngBytes}
                  onClick={downloadEncryptedPng}
                  className="rounded-md bg-gray-700 px-4 py-2.5 text-sm font-semibold text-white disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-600 transition-colors"
                >
                  Download Encrypted PNG
                </button>
              </div>

              {encStatus && <SmallStatus>{encStatus}</SmallStatus>}
            </>
          ) : (
            <>
              <div className="mb-4">
                <input
                  type="file"
                  accept="image/png"
                  disabled={!keyOk}
                  onChange={(e) => setEncFile(e.target.files?.[0] || null)}
                  className="block w-full text-sm text-gray-600 file:mr-4 file:py-2 file:px-4 file:rounded-md file:border-0 file:text-sm file:font-semibold file:bg-gray-900 file:text-white hover:file:bg-gray-800 file:cursor-pointer disabled:opacity-50"
                />
                <div className="mt-2 text-xs text-gray-600 leading-relaxed">
                  Upload file{" "}
                  <span className="font-semibold">encrypted_*.png</span> hasil
                  dari tombol Download Encrypted PNG.
                  <br />
                  Pastikan pilihan S-box di sidebar sama dengan saat encrypt.
                </div>
              </div>

              {encFileUrl ? (
                <div className="mb-4 overflow-hidden rounded-lg border border-gray-200 bg-white shadow-sm">
                  <div className="border-b border-gray-200 bg-gray-50 px-3 py-2 text-xs font-semibold text-gray-700">
                    Uploaded Encrypted PNG
                  </div>
                  <div className="p-2">
                    <img
                      src={encFileUrl}
                      alt="encrypted file"
                      className="max-h-48 w-full object-contain rounded"
                    />
                  </div>
                </div>
              ) : (
                <div className="mb-4 rounded-lg border border-gray-200 bg-white p-4 text-center text-xs text-gray-500">
                  Upload encrypted PNG dulu.
                </div>
              )}

              {decUrl ? (
                <div className="mb-4 overflow-hidden rounded-lg border border-gray-200 bg-white shadow-sm">
                  <div className="border-b border-gray-200 bg-gray-50 px-3 py-2 text-xs font-semibold text-gray-700">
                    Decrypted Result
                  </div>
                  <div className="p-2">
                    <img
                      src={decUrl}
                      alt="decrypted"
                      className="max-h-48 w-full object-contain rounded"
                    />
                  </div>
                </div>
              ) : (
                <div className="mb-4 rounded-lg border border-gray-200 bg-white p-4 text-center text-xs text-gray-500">
                  Klik Decrypt Image untuk melihat hasil decrypt.
                </div>
              )}

              <div className="flex flex-wrap gap-2 mb-3">
                <button
                  disabled={!encFile || !keyOk}
                  onClick={doDecryptImage}
                  className="rounded-md bg-gray-900 px-4 py-2.5 text-sm font-semibold text-white disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-800 transition-colors"
                >
                  Decrypt Image
                </button>
                <button
                  disabled={!decBlob}
                  onClick={downloadDecrypted}
                  className="rounded-md bg-gray-700 px-4 py-2.5 text-sm font-semibold text-white disabled:opacity-40 disabled:cursor-not-allowed hover:bg-gray-600 transition-colors"
                >
                  Download Decrypted
                </button>
              </div>

              {decStatus && <SmallStatus>{decStatus}</SmallStatus>}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
