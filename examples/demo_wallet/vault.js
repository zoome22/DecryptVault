// Demo wallet extension (synthetic) for the pipeline smoke test.
// NOT a real wallet. Mirrors browser-passworder: PBKDF2 -> AES-GCM over a
// self-describing vault record { data, iv, salt, iterations }.

function loadVault(store) {
  // storage: read the persisted self-describing vault record
  const raw = store.getItem("vault");
  return raw;
}

async function deriveAesKey(password, salt, iterations) {
  const km = await crypto.subtle.importKey("raw", enc(password), { name: "PBKDF2" }, false, ["deriveKey"]);
  return await crypto.subtle.deriveKey({ name: "PBKDF2", salt: salt, iterations: iterations, hash: "SHA-256" }, km, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}

async function decryptVault(password, vaultStr) {
  const vault = JSON.parse(vaultStr);
  const key = await deriveAesKey(password, b64(vault.salt), vault.iterations);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(vault.iv) }, key, b64(vault.data));
  return JSON.parse(new TextDecoder().decode(plain)).mnemonic;
}

async function unlock(password) {
  return await decryptVault(password, loadVault(window.localStorage));
}

