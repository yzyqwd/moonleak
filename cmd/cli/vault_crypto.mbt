///|
/// Default PBKDF2-HMAC-SHA256 iteration count for encrypting CLI Vault files at rest.
let default_vault_kdf_iterations : Int32 = 100000

///|
let vault_mac_domain : String = "moonleak-vault-v1:"

///|
let hex_chars : String = "0123456789abcdef"

///|
fn bytes_to_hex(data : Bytes) -> String {
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let b = data[i].to_int()
    buf.write_char(
      hex_chars.code_unit_at((b >> 4) & 0x0F).to_int().unsafe_to_char(),
    )
    buf.write_char(hex_chars.code_unit_at(b & 0x0F).to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
fn hex_nibble(cu : Int32) -> Int32 {
  if cu >= 48 && cu <= 57 {
    cu - 48
  } else if cu >= 97 && cu <= 102 {
    cu - 97 + 10
  } else if cu >= 65 && cu <= 70 {
    cu - 65 + 10
  } else {
    -1
  }
}

///|
fn hex_to_bytes(s : String) -> Bytes? {
  if s.length() % 2 != 0 {
    return None
  }
  let out : Array[Byte] = []
  let mut i = 0
  while i < s.length() {
    let hi = hex_nibble(s.code_unit_at(i).to_int())
    let lo = hex_nibble(s.code_unit_at(i + 1).to_int())
    if hi < 0 || lo < 0 {
      return None
    }
    out.push(((hi << 4) | lo).to_byte())
    i = i + 2
  }
  Some(Bytes::from_array(out))
}

///|
fn constant_time_eq(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i = 0; i < a.length(); i = i + 1 {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
/// PBKDF2-HMAC-SHA256 (RFC 2898) deriving `dk_len` bytes (must be a multiple of 32).
fn pbkdf2_hmac_sha256(
  password : Bytes,
  salt : Bytes,
  iterations : Int32,
  dk_len : Int32,
) -> Bytes {
  let blocks = (dk_len + 31) / 32
  let out : Array[Byte] = []
  let hasher = @crypto.SHA256::new()
  for block_idx = 1; block_idx <= blocks; block_idx = block_idx + 1 {
    let salt_block : Array[Byte] = []
    for i = 0; i < salt.length(); i = i + 1 {
      salt_block.push(salt[i])
    }
    salt_block.push(((block_idx >> 24) & 0xFF).to_byte())
    salt_block.push(((block_idx >> 16) & 0xFF).to_byte())
    salt_block.push(((block_idx >> 8) & 0xFF).to_byte())
    salt_block.push((block_idx & 0xFF).to_byte())
    let mut u = @crypto.hmac(
      hasher,
      password[:],
      Bytes::from_array(salt_block)[:],
    )
    let acc : FixedArray[Byte] = FixedArray::make(32, b'\x00')
    for k = 0; k < 32; k = k + 1 {
      acc[k] = u[k]
    }
    for iter = 2; iter <= iterations; iter = iter + 1 {
      let _ = iter
      let prev = Bytes::makei(32, fn(k) { u[k] })
      u = @crypto.hmac(hasher, password[:], prev[:])
      for k = 0; k < 32; k = k + 1 {
        acc[k] = (acc[k].to_int() ^ u[k].to_int()).to_byte()
      }
    }
    for k = 0; k < 32 && out.length() < dk_len; k = k + 1 {
      out.push(acc[k])
    }
  }
  Bytes::from_array(out)
}

///|
fn compute_vault_mac(
  mac_key : Bytes,
  salt : Bytes,
  nonce : Bytes,
  ciphertext : Bytes,
) -> Bytes {
  let domain = @utf8.encode(vault_mac_domain[:])
  let msg : Array[Byte] = []
  for i = 0; i < domain.length(); i = i + 1 {
    msg.push(domain[i])
  }
  for i = 0; i < salt.length(); i = i + 1 {
    msg.push(salt[i])
  }
  for i = 0; i < nonce.length(); i = i + 1 {
    msg.push(nonce[i])
  }
  for i = 0; i < ciphertext.length(); i = i + 1 {
    msg.push(ciphertext[i])
  }
  let tag = @crypto.hmac(
    @crypto.SHA256::new(),
    mac_key[:],
    Bytes::from_array(msg)[:],
  )
  Bytes::makei(32, fn(i) { tag[i] })
}

///|
fn derive_enc_and_mac_keys(
  passphrase : String,
  salt : Bytes,
  iterations : Int32,
) -> (Bytes, Bytes) {
  // Single-block PBKDF2 (32B master key, avoids 2x defender penalty in multi-block PBKDF2),
  // followed by domain-separated HMAC-SHA256 subkey expansion.
  let pw_bytes = @utf8.encode(passphrase[:])
  let master = pbkdf2_hmac_sha256(pw_bytes, salt, iterations, 32)
  let hasher = @crypto.SHA256::new()
  let enc_arr = @crypto.hmac(
    hasher,
    master[:],
    @utf8.encode("moonleak-vault-enc-v1"[:])[:],
  )
  let mac_arr = @crypto.hmac(
    hasher,
    master[:],
    @utf8.encode("moonleak-vault-mac-v1"[:])[:],
  )
  (
    Bytes::makei(32, fn(i) { enc_arr[i] }),
    Bytes::makei(32, fn(i) { mac_arr[i] }),
  )
}

///|
/// Encrypt plaintext Vault JSON using Encrypt-then-MAC:
/// PBKDF2-HMAC-SHA256 -> ChaCha20 (256-bit) + HMAC-SHA256.
fn encrypt_vault_json_with_params(
  plain_json : String,
  passphrase : String,
  salt : Bytes,
  nonce : Bytes,
  iterations : Int32,
) -> Result[String, String] {
  if passphrase.length() == 0 {
    return Err("Vault encryption passphrase must not be empty")
  }
  if salt.length() != 16 || nonce.length() != 12 {
    return Err("Invalid salt or nonce length")
  }
  if iterations < 1 {
    return Err("Invalid PBKDF2 iteration count")
  }
  let (enc_key, mac_key) = derive_enc_and_mac_keys(passphrase, salt, iterations)
  let plain_bytes = @utf8.encode(plain_json[:])
  let cipher_buf : FixedArray[Byte] = FixedArray::make(
    plain_bytes.length(),
    b'\x00',
  )
  let chacha = @crypto.ChaCha::chacha20(enc_key, nonce, counter=1) catch {
    err => return Err("ChaCha20 initialization failed: " + err.to_string())
  }
  chacha.transform(plain_bytes, cipher_buf)
  let ciphertext = Bytes::makei(plain_bytes.length(), fn(i) { cipher_buf[i] })
  let mac = compute_vault_mac(mac_key, salt, nonce, ciphertext)

  let root : Map[String, Json] = Map([])
  root.set("version", Json::string("1"))
  root.set("encrypted", Json::boolean(true))
  root.set("kdf", Json::string("pbkdf2-hmac-sha256"))
  root.set("iterations", Json::number(iterations.to_double()))
  root.set("cipher", Json::string("chacha20-hmac-sha256"))
  root.set("salt", Json::string(bytes_to_hex(salt)))
  root.set("nonce", Json::string(bytes_to_hex(nonce)))
  root.set("ciphertext", Json::string(bytes_to_hex(ciphertext)))
  root.set("mac", Json::string(bytes_to_hex(mac)))
  Ok(Json::object(root).stringify(indent=2))
}

///|
/// Encrypt plaintext Vault JSON using OS CSPRNG salt (16B) and nonce (12B).
fn encrypt_vault_json(
  plain_json : String,
  passphrase : String,
) -> Result[String, String] {
  let salt = match os_random_bytes(16) {
    Some(b) => b
    None => return Err("OS CSPRNG unavailable on this target")
  }
  let nonce = match os_random_bytes(12) {
    Some(b) => b
    None => return Err("OS CSPRNG unavailable on this target")
  }
  encrypt_vault_json_with_params(
    plain_json, passphrase, salt, nonce, default_vault_kdf_iterations,
  )
}

///|
/// Inspect whether a Vault JSON string is an encrypted envelope (`"encrypted": true`).
fn is_encrypted_vault_json(raw_json : String) -> Bool {
  let parsed = @json.parse(raw_json[:]) catch { _ => return false }
  match parsed {
    Object(root) =>
      match root.get("encrypted") {
        Some(True) => true
        _ => false
      }
    _ => false
  }
}

///|
/// Decrypt an encrypted Vault JSON envelope after verifying HMAC-SHA256 in constant time.
fn decrypt_vault_json(
  envelope_json : String,
  passphrase : String,
) -> Result[String, String] {
  if passphrase.length() == 0 {
    return Err("Vault decryption passphrase must not be empty")
  }
  let parsed = @json.parse(envelope_json[:]) catch {
    err => return Err("Invalid encrypted vault JSON: " + err.to_string())
  }
  match parsed {
    Object(root) => {
      let cipher = match root.get("cipher") {
        Some(String(s)) => s
        _ => return Err("Missing `cipher` field in encrypted vault")
      }
      if cipher != "chacha20-hmac-sha256" {
        return Err("Unsupported vault cipher: " + cipher)
      }
      let iterations = match root.get("iterations") {
        Some(Number(n, ..)) => n.to_int()
        _ => return Err("Missing `iterations` field in encrypted vault")
      }
      if iterations < 1 || iterations > 2000000 {
        return Err("Unsupported PBKDF2 iteration count")
      }
      let salt_hex = match root.get("salt") {
        Some(String(s)) => s
        _ => return Err("Missing `salt` field in encrypted vault")
      }
      let nonce_hex = match root.get("nonce") {
        Some(String(s)) => s
        _ => return Err("Missing `nonce` field in encrypted vault")
      }
      let ct_hex = match root.get("ciphertext") {
        Some(String(s)) => s
        _ => return Err("Missing `ciphertext` field in encrypted vault")
      }
      let mac_hex = match root.get("mac") {
        Some(String(s)) => s
        _ => return Err("Missing `mac` field in encrypted vault")
      }
      let salt = match hex_to_bytes(salt_hex) {
        Some(b) if b.length() == 16 => b
        _ => return Err("Invalid `salt` hex in encrypted vault")
      }
      let nonce = match hex_to_bytes(nonce_hex) {
        Some(b) if b.length() == 12 => b
        _ => return Err("Invalid `nonce` hex in encrypted vault")
      }
      let ciphertext = match hex_to_bytes(ct_hex) {
        Some(b) => b
        None => return Err("Invalid `ciphertext` hex in encrypted vault")
      }
      let expected_mac = match hex_to_bytes(mac_hex) {
        Some(b) if b.length() == 32 => b
        _ => return Err("Invalid `mac` hex in encrypted vault")
      }
      let (enc_key, mac_key) = derive_enc_and_mac_keys(
        passphrase, salt, iterations,
      )
      let actual_mac = compute_vault_mac(mac_key, salt, nonce, ciphertext)
      if !constant_time_eq(actual_mac, expected_mac) {
        return Err(
          "Vault authentication failed (wrong key or tampered vault file)",
        )
      }
      let plain_buf : FixedArray[Byte] = FixedArray::make(
        ciphertext.length(),
        b'\x00',
      )
      let chacha = @crypto.ChaCha::chacha20(enc_key, nonce, counter=1) catch {
        err => return Err("ChaCha20 initialization failed: " + err.to_string())
      }
      chacha.transform(ciphertext, plain_buf)
      let plain_bytes = Bytes::makei(ciphertext.length(), fn(i) { plain_buf[i] })
      let decoded = @utf8.decode(plain_bytes[:]) catch {
        _ => return Err("Decrypted vault payload is not valid UTF-8")
      }
      Ok(decoded)
    }
    _ => Err("Encrypted vault root must be a JSON object")
  }
}
