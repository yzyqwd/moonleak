///|
test "vault_crypto: PBKDF2-HMAC-SHA256 matches RFC 6070 / standard test vectors" {
  let pw = @utf8.encode("password"[:])
  let salt = @utf8.encode("salt"[:])
  let dk1 = pbkdf2_hmac_sha256(pw, salt, 1, 32)
  assert_eq(
    bytes_to_hex(dk1),
    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
  )
  let dk2 = pbkdf2_hmac_sha256(pw, salt, 2, 32)
  assert_eq(
    bytes_to_hex(dk2),
    "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
  )
}

///|
test "vault_crypto: encrypt and decrypt round-trip preserves Unicode vault JSON" {
  let plain = "{\"version\":\"1\",\"entries\":[{\"placeholder\":\"{{MOONLEAK_AWS_ACCESS_KEY_ID_1}}\",\"original\":\"secret-🚀-中文\"}]}"
  let salt = Bytes::makei(16, fn(i) { (i + 1).to_byte() })
  let nonce = Bytes::makei(12, fn(i) { (0xA0 + i).to_byte() })
  let enc = match
    encrypt_vault_json_with_params(
      plain, "correct-horse-battery", salt, nonce, 1000,
    ) {
    Ok(s) => s
    Err(e) => fail("expected encrypt success, got: " + e)
  }
  assert_true(is_encrypted_vault_json(enc))
  assert_false(enc.contains("secret-🚀-中文"))
  assert_false(enc.contains("MOONLEAK_AWS_ACCESS_KEY_ID_1"))

  let dec = match decrypt_vault_json(enc, "correct-horse-battery") {
    Ok(s) => s
    Err(e) => fail("expected decrypt success, got: " + e)
  }
  assert_eq(dec, plain)
}

///|
test "vault_crypto: wrong passphrase fails MAC authentication before decryption" {
  let plain = "{\"version\":\"1\",\"entries\":[]}"
  let salt = Bytes::makei(16, fn(i) { (i + 11).to_byte() })
  let nonce = Bytes::makei(12, fn(i) { (i + 3).to_byte() })
  let enc = match
    encrypt_vault_json_with_params(plain, "right-key", salt, nonce, 1000) {
    Ok(s) => s
    Err(e) => fail(e)
  }
  match decrypt_vault_json(enc, "wrong-key") {
    Ok(_) => fail("expected decryption failure with wrong key")
    Err(msg) => assert_true(msg.contains("authentication failed"))
  }
}

///|
test "vault_crypto: tampered ciphertext is rejected by Encrypt-then-MAC" {
  let plain = "{\"version\":\"1\",\"entries\":[{\"original\":\"top-secret\"}]}"
  let salt = Bytes::makei(16, fn(i) { (0x10 + i).to_byte() })
  let nonce = Bytes::makei(12, fn(i) { (0x20 + i).to_byte() })
  let enc = match
    encrypt_vault_json_with_params(plain, "my-passphrase", salt, nonce, 1000) {
    Ok(s) => s
    Err(e) => fail(e)
  }
  // Flip one hex nibble inside the ciphertext field
  let tampered = enc.replace(
    old="\"ciphertext\": \"",
    new="\"ciphertext\": \"ff",
  )
  match decrypt_vault_json(tampered, "my-passphrase") {
    Ok(_) => fail("expected tampered ciphertext to be rejected")
    Err(msg) =>
      assert_true(
        msg.contains("authentication failed") || msg.contains("Invalid"),
      )
  }
}

///|
test "vault_crypto: plaintext vault JSON is not flagged as encrypted" {
  let plain = "{\"version\":\"1\",\"entries\":[]}"
  assert_false(is_encrypted_vault_json(plain))
  assert_false(is_encrypted_vault_json("not json at all"))
}
