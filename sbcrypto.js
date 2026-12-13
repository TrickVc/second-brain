// เข้ารหัสแบบ AES-256-GCM คีย์มาจากรหัสผ่านด้วย PBKDF2-SHA256 · ใช้ร่วมกันทั้งในเบราว์เซอร์และ Node (สคริปต์ publish)
(function (root) {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const subtle = () => (root.crypto || globalThis.crypto).subtle;
  const rand = n => (root.crypto || globalThis.crypto).getRandomValues(new Uint8Array(n));
  const b64 = u => { let s = ""; for (const b of u) s += String.fromCharCode(b); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  async function deriveKey(pass, salt, iter) {
    const base = await subtle().importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveKey"]);
    return subtle().deriveKey({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function encryptJSON(key, obj) {
    const iv = rand(12);
    const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(obj))));
    return { iv: b64(iv), ct: b64(ct) };
  }
  async function decryptJSON(key, box) {
    const pt = await subtle().decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, key, unb64(box.ct));
    return JSON.parse(dec.decode(pt));
  }
  async function seal(pass, obj, iter = 600000, saltIn = null) {
    const salt = saltIn || rand(16), key = await deriveKey(pass, salt, iter);
    return { key, payload: { v: 1, kdf: "pbkdf2-sha256", iter, salt: b64(salt), ...(await encryptJSON(key, obj)) } };
  }
  async function open(pass, payload) {
    const key = await deriveKey(pass, unb64(payload.salt), payload.iter);
    return { key, data: await decryptJSON(key, payload) };
  }
  const api = { deriveKey, encryptJSON, decryptJSON, seal, open, b64, unb64 };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.SBCrypto = api;
})(typeof window !== "undefined" ? window : globalThis);
