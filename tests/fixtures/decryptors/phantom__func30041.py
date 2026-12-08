def decrypt(record, password):
    import json

    def derive(keymat, rec):
        # [2] func 30014: KDF dispatch on rec.kdf, salt decoded from record
        kdf = rec["kdf"]
        salt = from_b58(rec["salt"])
        if kdf == "scrypt":
            # scrypt(u, decode(salt), {N:2**12=4096, r:8, p:1, dkLen:32})
            return scrypt(keymat, salt, 4096, 8, 1, 32)
        if kdf == "pbkdf2":
            # pbkdf2(u, decode(salt), rec.iterations, 32, rec.digest)
            return pbkdf2(keymat, salt, rec["iterations"], 32, rec["digest"])
        assert False, "unconfirmed: kdf " + str(kdf)

    def opn(rec, keymat):
        # [2] func 30018: secretbox.open(decode(encrypted), decode(nonce), derive(key, rec))
        key = derive(keymat, rec)
        return secretbox_open(key, from_b58(rec["nonce"]), from_b58(rec["encrypted"]))

    def m1(rec, keymat):
        # [2] func 30019: try raw key material, then legacy UTF-8 re-encode retry
        try:
            return opn(rec, keymat)
        except:
            return opn(rec, as_bytes(to_utf8(keymat)))

    # Stage 1 (device key): load key record .encryption.encryptionKey -> encryptedKey,
    # derive from password, secretbox open -> device encryption key bytes (func 30048/30061/30070)
    key_rec = record[".phantom-labs.encryption.encryptionKey"]["encryptedKey"]
    device_key = m1(key_rec, as_bytes(password))

    # Stage 2 (content): the stored encrypted seed record's `content` has the same
    # {encrypted, nonce, kdf, salt, ...} shape; derive from the device key (func 30041/30042)
    content = None
    for k in record:
        if ".vault.seed." in k and ".cache." not in k:
            v = record[k]
            if isinstance(v, dict) and "content" in v:
                content = v["content"]
                break
    assert content is not None, "unconfirmed: seed content record"

    pt = m1(content, device_key)
    # func 30041: JSON.parse(Buffer.from(r).toString()) -> return the plaintext text
    return to_utf8(pt)