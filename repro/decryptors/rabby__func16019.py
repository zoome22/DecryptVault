def decrypt(record, password):
    import json

    # [1]① Vault load: locate the encrypted vault record {data, iv, salt, keyMetadata}.
    # record is the whole extension storage; the vault with the mnemonic lives under
    # keyringState*.vault. Collect candidate blobs, preferring the "vault" field.
    candidates = []
    for path, obj in find_records(record, ["data", "iv", "salt", "keyMetadata"]):
        candidates.append(obj)

    # Prefer the actual vault blobs (largest data) over the small "booted" check blob.
    def datalen(o):
        try:
            return len(o.get("data", ""))
        except:
            return 0
    candidates.sort(key=datalen, reverse=True)

    last_err = None
    for blob in candidates:
        try:
            data = from_b64(blob["data"])
            iv = from_b64(blob["iv"])
            salt = from_b64(blob["salt"])
            # [1]① iterations from the record's own keyMetadata.params
            iterations = blob["keyMetadata"]["params"]["iterations"]

            # [1]② KDF: PBKDF2-HMAC-SHA256, password as utf-8 bytes, 256-bit (32-byte) key
            pw = as_bytes(password)
            key = pbkdf2(pw, salt, iterations, 32, "sha256")

            # [1]③ Decrypt: AES-256-GCM, iv from record, 128-bit tag at end of data (default)
            pt = aes_gcm_decrypt(key, iv, data)

            # [1]④ Plaintext interpretation: utf-8 text, parsed as JSON (array of keyrings)
            text = to_utf8(pt)
            json.loads(text)
            return text
        except:
            last_err = True
            continue

    assert False, "Incorrect password"
