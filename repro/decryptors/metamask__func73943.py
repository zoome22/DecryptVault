def decrypt(record, password):
    import json
    # ① Vault load: find the vault record {data, iv, salt, keyMetadata}
    matches = find_records(record, ["data", "iv", "salt", "keyMetadata"])
    assert matches, "unconfirmed: vault record with data/iv/salt/keyMetadata not found"
    vault = matches[0][1]
    km = vault["keyMetadata"]
    assert km, "unconfirmed: default keyMetadata constant r"
    iterations = km["params"]["iterations"]

    # ② KDF: PBKDF2-HMAC-SHA256, salt from record.salt (base64), 256-bit key
    salt = from_b64(vault["salt"])
    pw = as_bytes(password)
    key = pbkdf2(pw, salt, iterations, 32, "sha256")

    # ③ Decryption: AES-256-GCM, iv from record.iv (base64), data from record.data (base64)
    iv = from_b64(vault["iv"])
    data = from_b64(vault["data"])
    pt = aes_gcm_decrypt(key, iv, data)

    # ④ Plaintext interpretation: UTF-8 decode then JSON.parse
    text = to_utf8(pt)
    json.loads(text)
    return text