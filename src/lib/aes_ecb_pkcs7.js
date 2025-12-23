// src/lib/aes_ecb_pkcs7.js
// AES-128 ECB + PKCS7
// Support: custom S-Box (untuk K1/K2/...)
// Public exports default pakai AES standard, tapi kamu bisa bikin instance custom via createAesEcbPkcs7(sboxArray)

const AES_SBOX_STD = [
  99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118,
  202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192,
  183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21,
  4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117,
  9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132,
  83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207,
  208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168,
  81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210,
  205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115,
  96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219,
  224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121,
  231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8,
  186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138,
  112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158,
  225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223,
  140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22
];

const RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36];
const Nr = 10;

const te = new TextEncoder();
const td = new TextDecoder();

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}
export function hexToBytes(hex) {
  const clean = (hex || "").trim().replace(/^0x/i, "").replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error("Hex length harus genap");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i*2, i*2+2), 16);
  return out;
}

export function bytesToBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
export function base64ToBytes(b64) {
  const bin = atob((b64 || "").trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pkcs7Pad(data) {
  const rem = data.length % 16;
  const padLen = rem === 0 ? 16 : 16 - rem;
  const out = new Uint8Array(data.length + padLen);
  out.set(data, 0);
  out.fill(padLen, data.length);
  return out;
}
function pkcs7Unpad(data) {
  if (!data.length) throw new Error("Cannot unpad empty data");
  if (data.length % 16 !== 0) throw new Error("Invalid padded length");
  const padLen = data[data.length - 1];
  if (padLen < 1 || padLen > 16) throw new Error("Invalid padding");
  for (let i = data.length - padLen; i < data.length; i++) {
    if (data[i] !== padLen) throw new Error("Invalid padding (mismatch)");
  }
  return data.slice(0, data.length - padLen);
}

function xtime(a) {
  return (a & 0x80) ? (((a << 1) ^ 0x1B) & 0xFF) : ((a << 1) & 0xFF);
}
function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xFF;
    if (hi) a ^= 0x1B;
    b >>= 1;
  }
  return p & 0xFF;
}

export function createAesEcbPkcs7(customSboxArray) {
  if (!Array.isArray(customSboxArray) || customSboxArray.length !== 256) {
    throw new Error("S-Box harus array 256 elemen (0..255).");
  }

  // pakai Uint8 biar cepat
  const AES_SBOX = new Uint8Array(customSboxArray.map((v) => v & 0xFF));

  // inverse sbox
  const INV_AES_SBOX = (() => {
    const inv = new Uint8Array(256);
    for (let i = 0; i < 256; i++) inv[AES_SBOX[i]] = i;
    return inv;
  })();

  function addRoundKey(state, roundKey16) {
    for (let i = 0; i < 16; i++) state[i] ^= roundKey16[i];
  }
  function subBytes(state) {
    for (let i = 0; i < 16; i++) state[i] = AES_SBOX[state[i]];
  }
  function invSubBytes(state) {
    for (let i = 0; i < 16; i++) state[i] = INV_AES_SBOX[state[i]];
  }

  function shiftRows(state) {
    const t = state.slice();
    state[0]=t[0];  state[1]=t[5];  state[2]=t[10]; state[3]=t[15];
    state[4]=t[4];  state[5]=t[9];  state[6]=t[14]; state[7]=t[3];
    state[8]=t[8];  state[9]=t[13]; state[10]=t[2]; state[11]=t[7];
    state[12]=t[12];state[13]=t[1]; state[14]=t[6]; state[15]=t[11];
  }
  function invShiftRows(state) {
    const t = state.slice();
    state[0]=t[0];  state[1]=t[13]; state[2]=t[10]; state[3]=t[7];
    state[4]=t[4];  state[5]=t[1];  state[6]=t[14]; state[7]=t[11];
    state[8]=t[8];  state[9]=t[5];  state[10]=t[2]; state[11]=t[15];
    state[12]=t[12];state[13]=t[9];  state[14]=t[6]; state[15]=t[3];
  }

  function mixSingleColumn(col) {
    const t = col[0] ^ col[1] ^ col[2] ^ col[3];
    const u = col[0];
    col[0] ^= t ^ xtime(col[0] ^ col[1]);
    col[1] ^= t ^ xtime(col[1] ^ col[2]);
    col[2] ^= t ^ xtime(col[2] ^ col[3]);
    col[3] ^= t ^ xtime(col[3] ^ u);
  }
  function mixColumns(state) {
    for (let i = 0; i < 16; i += 4) {
      const col = [state[i], state[i+1], state[i+2], state[i+3]];
      mixSingleColumn(col);
      state[i]=col[0]; state[i+1]=col[1]; state[i+2]=col[2]; state[i+3]=col[3];
    }
  }
  function invMixColumns(state) {
    for (let i = 0; i < 16; i += 4) {
      const a0=state[i], a1=state[i+1], a2=state[i+2], a3=state[i+3];
      state[i]   = gmul(a0,0x0e) ^ gmul(a1,0x0b) ^ gmul(a2,0x0d) ^ gmul(a3,0x09);
      state[i+1] = gmul(a0,0x09) ^ gmul(a1,0x0e) ^ gmul(a2,0x0b) ^ gmul(a3,0x0d);
      state[i+2] = gmul(a0,0x0d) ^ gmul(a1,0x09) ^ gmul(a2,0x0e) ^ gmul(a3,0x0b);
      state[i+3] = gmul(a0,0x0b) ^ gmul(a1,0x0d) ^ gmul(a2,0x09) ^ gmul(a3,0x0e);
    }
  }

  function keyExpansionAES128(keyBytes16) {
    if (keyBytes16.length !== 16) throw new Error("Key harus 16 byte (AES-128)");
    const ks = new Uint8Array(16 * (Nr + 1)); // 176
    ks.set(keyBytes16, 0);

    let bytesGenerated = 16;
    let rconIter = 0;
    const temp = new Uint8Array(4);

    while (bytesGenerated < ks.length) {
      for (let i = 0; i < 4; i++) temp[i] = ks[bytesGenerated - 4 + i];

      if (bytesGenerated % 16 === 0) {
        // RotWord
        const t0 = temp[0];
        temp[0]=temp[1]; temp[1]=temp[2]; temp[2]=temp[3]; temp[3]=t0;
        // SubWord pakai SBOX terpilih
        for (let i = 0; i < 4; i++) temp[i] = AES_SBOX[temp[i]];
        // Rcon
        temp[0] ^= RCON[rconIter++];
      }

      for (let i = 0; i < 4; i++) {
        ks[bytesGenerated] = ks[bytesGenerated - 16] ^ temp[i];
        bytesGenerated++;
      }
    }
    return ks;
  }

  function aesEncryptBlock(block16, keyBytes16) {
    const state = Uint8Array.from(block16);
    const roundKeys = keyExpansionAES128(keyBytes16);

    addRoundKey(state, roundKeys.slice(0, 16));
    for (let r = 1; r < Nr; r++) {
      subBytes(state);
      shiftRows(state);
      mixColumns(state);
      addRoundKey(state, roundKeys.slice(16 * r, 16 * (r + 1)));
    }
    subBytes(state);
    shiftRows(state);
    addRoundKey(state, roundKeys.slice(16 * Nr, 16 * (Nr + 1)));
    return state;
  }

  function aesDecryptBlock(block16, keyBytes16) {
    const state = Uint8Array.from(block16);
    const roundKeys = keyExpansionAES128(keyBytes16);

    addRoundKey(state, roundKeys.slice(16 * Nr, 16 * (Nr + 1)));
    invShiftRows(state);
    invSubBytes(state);

    for (let r = Nr - 1; r >= 1; r--) {
      addRoundKey(state, roundKeys.slice(16 * r, 16 * (r + 1)));
      invMixColumns(state);
      invShiftRows(state);
      invSubBytes(state);
    }

    addRoundKey(state, roundKeys.slice(0, 16));
    return state;
  }

  function encryptAesEcbPkcs7(plaintext, keyStr) {
    const keyBytes = te.encode(keyStr);
    if (keyBytes.length !== 16) throw new Error("Key harus tepat 16 karakter (16 byte)");
    const data = pkcs7Pad(te.encode(plaintext));

    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i += 16) {
      out.set(aesEncryptBlock(data.slice(i, i + 16), keyBytes), i);
    }
    return bytesToHex(out);
  }

  function decryptAesEcbPkcs7(cipherHex, keyStr) {
    const keyBytes = te.encode(keyStr);
    if (keyBytes.length !== 16) throw new Error("Key harus tepat 16 karakter (16 byte)");
    const ct = hexToBytes(cipherHex);
    if (ct.length % 16 !== 0) throw new Error("Ciphertext hex harus kelipatan 16 byte");

    const out = new Uint8Array(ct.length);
    for (let i = 0; i < ct.length; i += 16) {
      out.set(aesDecryptBlock(ct.slice(i, i + 16), keyBytes), i);
    }
    return td.decode(pkcs7Unpad(out));
  }

  function encryptBytesAesEcbPkcs7(bytes, keyStr) {
    const keyBytes = te.encode(keyStr);
    if (keyBytes.length !== 16) throw new Error("Key harus tepat 16 karakter (16 byte)");
    const data = pkcs7Pad(bytes);

    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i += 16) {
      out.set(aesEncryptBlock(data.slice(i, i + 16), keyBytes), i);
    }
    return out;
  }

  function decryptBytesAesEcbPkcs7(cipherBytes, keyStr) {
    const keyBytes = te.encode(keyStr);
    if (keyBytes.length !== 16) throw new Error("Key harus tepat 16 karakter (16 byte)");
    if (cipherBytes.length % 16 !== 0) throw new Error("Cipher bytes harus kelipatan 16");

    const out = new Uint8Array(cipherBytes.length);
    for (let i = 0; i < cipherBytes.length; i += 16) {
      out.set(aesDecryptBlock(cipherBytes.slice(i, i + 16), keyBytes), i);
    }
    return pkcs7Unpad(out);
  }

  return {
    encryptAesEcbPkcs7,
    decryptAesEcbPkcs7,
    encryptBytesAesEcbPkcs7,
    decryptBytesAesEcbPkcs7,
  };
}

// default instance = AES standard
const _std = createAesEcbPkcs7(AES_SBOX_STD);

export const encryptAesEcbPkcs7 = _std.encryptAesEcbPkcs7;
export const decryptAesEcbPkcs7 = _std.decryptAesEcbPkcs7;
export const encryptBytesAesEcbPkcs7 = _std.encryptBytesAesEcbPkcs7;
export const decryptBytesAesEcbPkcs7 = _std.decryptBytesAesEcbPkcs7;
export const AES_SBOX_STANDARD = AES_SBOX_STD;
