def decrypt(record, password):
    import binascii

    # Recompute Trust's hashed password (same transform as the stage-1 outer vault flow):
    # PBKDF2-HMAC-SHA512(UTF-8 password, HexCoding.decode(trust:pbkdf2.salt), 20000, 512) -> "0x"+lowercase hex
    pb = record["trust:pbkdf2"]
    salt_bytes = from_hex(pb["salt"])
    hashed = pbkdf2(as_bytes(password), salt_bytes, 20000, 512, "sha512")
    pw_str = "0x" + binascii.hexlify(hashed).decode()
    # S = M9(b9(d)): the password string taken as UTF-8 bytes
    S = as_bytes(pw_str)

    # [1]-5 Inner record load: the pointer target keystore-v3 record
    ks = record["c083f3d4-068d-411c-964c-7429f645d699"]
    assert ks["version"] == 3, "unconfirmed: keystore version != 3"
    crypto = ks["crypto"]
    kdfparams = crypto["kdfparams"]
    salt = from_hex(kdfparams["salt"])

    # [1]-6 KDF: derive key (standard keystore-v3 roles n,r,p,dklen)
    kdf = crypto["kdf"]
    if kdf == "scrypt":
        dk = scrypt(S, salt, kdfparams["n"], kdfparams["r"], kdfparams["p"], kdfparams["dklen"])
    elif kdf == "pbkdf2":
        dk = pbkdf2(S, salt, kdfparams["c"], kdfparams["dklen"], "sha256")
    else:
        assert False, "unconfirmed: kdf " + str(kdf)

    ciphertext = from_hex(crypto["ciphertext"])

    # [1]-7 MAC verify then AES-128-CTR decrypt
    mac = keccak256(dk[16:32] + ciphertext)
    assert ct_equal(mac, from_hex(crypto["mac"])), "mac mismatch"
    iv = from_hex(crypto["cipherparams"]["iv"])
    pt = aes_ctr_decrypt(dk[0:16], iv, ciphertext)

    # [1]-8 Plaintext interpretation: UTF-8 -> BIP39 mnemonic
    return to_utf8(pt)
