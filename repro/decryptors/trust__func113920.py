def decrypt(record, password):
    import binascii
    # [1]-2-1 KDF (password hash): read hex salt from trust:pbkdf2, HexCoding.decode -> bytes,
    # PBKDF2-HMAC-SHA512 over UTF-8 password, iterations=20000, dkLen=512 bytes, then HexCoding.encode (0x+lowercase hex)
    pb = record["trust:pbkdf2"]
    salt_hex = pb["salt"]
    salt_bytes = from_hex(salt_hex)
    hashed = pbkdf2(as_bytes(password), salt_bytes, 20000, 512, "sha512")
    y = "0x" + binascii.hexlify(hashed).decode()

    # [1]-2-2 KDF (vault key): import y (utf-8) as PBKDF2 key material,
    # deriveKey salt=base64-decoded record.salt, iterations=10000, hash=SHA-256, AES-GCM 256-bit key
    vault = record["trust:vault"]
    rec_salt = from_b64(vault["salt"])
    key = pbkdf2(as_bytes(y), rec_salt, 10000, 32, "sha256")

    # [1]-3 Decryption: AES-GCM with iv=base64-decoded record.iv, data=base64-decoded record.data
    iv = from_b64(vault["iv"])
    data = from_b64(vault["data"])
    pt = aes_gcm_decrypt(key, iv, data)

    # [1]-4 Plaintext interpretation: UTF-8 decode
    return to_utf8(pt)
