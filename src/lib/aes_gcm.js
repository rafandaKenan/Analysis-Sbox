// src/lib/aes_gcm.js
// AES-GCM via WebCrypto (aman & "AES beneran")
// Output format: base64( salt(16) || iv(12) || ciphertext )

const enc = new TextEncoder();
const dec = new TextDecoder();

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function pbkdf2Key(password, salt, iterations = 200000) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function aesEncryptBytes(password, plainBytes) {
  if (!password || password.length < 4) {
    throw new Error("Kunci minimal 4 karakter.");
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await pbkdf2Key(password, salt);

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    plainBytes
  );

  const c = new Uint8Array(ciphertext);
  const packed = new Uint8Array(salt.length + iv.length + c.length);
  packed.set(salt, 0);
  packed.set(iv, salt.length);
  packed.set(c, salt.length + iv.length);

  return bytesToB64(packed);
}

export async function aesDecryptBytes(password, packedB64) {
  if (!password || password.length < 4) {
    throw new Error("Kunci minimal 4 karakter.");
  }

  const packed = b64ToBytes(packedB64);
  if (packed.length < 16 + 12 + 1) throw new Error("Ciphertext tidak valid.");

  const salt = packed.slice(0, 16);
  const iv = packed.slice(16, 28);
  const c = packed.slice(28);

  const key = await pbkdf2Key(password, salt);

  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    c
  );

  return new Uint8Array(plainBuf);
}

export async function aesEncryptText(password, text) {
  return aesEncryptBytes(password, enc.encode(text));
}

export async function aesDecryptText(password, packedB64) {
  const bytes = await aesDecryptBytes(password, packedB64);
  return dec.decode(bytes);
}
