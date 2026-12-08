def decrypt(record, password):
    # ① Vault load: find the stored object carrying salt/passwordIv (and the ciphertext)
    matches = find_records(record, ["salt", "passwordIv"])
    assert matches, "unconfirmed: vault record with salt/passwordIv not found"
    path, obj = matches[0]
    # ciphertext field: stored under 'mnemonic' (base64); parameter name in source is 'secret'
    ct_field = obj.get("mnemonic")
    if ct_field is None:
        ct_field = obj.get("secret")
    assert ct_field is not None, "unconfirmed: ciphertext field"
    # c(t): base64-decode the ciphertext string (str(124,base64))
    ct = from_b64(ct_field)
    # salt / passwordIv are stored as integer byte arrays
    salt = bytes(obj["salt"])
    iv = bytes(obj["passwordIv"])
    # ② KDF: PBKDF2-HMAC-SHA256, 300000 iters, 256-bit AES-GCM key; password UTF-8 encoded
    pw = as_bytes(password)
    key = pbkdf2(pw, salt, 300000, 32, "sha256")
    # ③ Decryption: AES-256-GCM, IV = passwordIv, tag appended to ciphertext
    pt = aes_gcm_decrypt(key, iv, ct)
    # ④ Plaintext interpretation: decode bytes to UTF-8 string
    return to_utf8(pt)