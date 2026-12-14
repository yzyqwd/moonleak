///|
#borrow(buf)
extern "C" fn read_stdin_chunk_ffi(
  buf : FixedArray[Byte],
  len : Int32,
) -> Int32 = "moonleak_read_stdin"

///|
/// Read all UTF-8 text from standard input until EOF (Native backend).
fn read_stdin_to_string() -> String {
  let all : Array[Byte] = []
  let chunk : FixedArray[Byte] = FixedArray::make(16384, b'\x00')
  while true {
    let n = read_stdin_chunk_ffi(chunk, 16384)
    if n <= 0 {
      break
    }
    for i = 0; i < n; i = i + 1 {
      all.push(chunk[i])
    }
  }
  @utf8.decode_lossy(Bytes::from_array(all)[:])
}

///|
#borrow(buf)
extern "C" fn write_stdout_bytes_ffi(buf : Bytes, len : Int32) -> Unit = "moonleak_write_stdout"

///|
/// Write exact UTF-8 text to stdout without extra trailing newline or CRLF mangling.
fn write_stdout_exact(text : String) -> Unit {
  let bytes = @utf8.encode(text[:])
  write_stdout_bytes_ffi(bytes, bytes.length())
}

///|
#borrow(buf)
extern "C" fn write_stderr_bytes_ffi(buf : Bytes, len : Int32) -> Unit = "moonleak_write_stderr"

///|
/// Write a diagnostic or security warning line to stderr (never polluting stdout pipes).
fn write_stderr_line(msg : String) -> Unit {
  let bytes = @utf8.encode((msg + "\n")[:])
  write_stderr_bytes_ffi(bytes, bytes.length())
}

///|
#borrow(buf)
extern "C" fn random_bytes_ffi(buf : FixedArray[Byte], len : Int32) -> Int32 = "moonleak_random_bytes"

///|
/// Fill `len` cryptographically secure random bytes from the OS CSPRNG.
fn os_random_bytes(len : Int32) -> Bytes? {
  if len <= 0 {
    return Some(b"")
  }
  let buf : FixedArray[Byte] = FixedArray::make(len, b'\x00')
  if random_bytes_ffi(buf, len) != 0 {
    return None
  }
  Some(Bytes::makei(len, fn(i) { buf[i] }))
}

///|
#borrow(path_buf)
extern "C" fn chmod_0600_ffi(path_buf : Bytes, path_len : Int32) -> Int32 = "moonleak_chmod_0600"

///|
/// Write a sensitive vault file with owner-only `0600` permissions on POSIX.
fn write_vault_file_secure(
  path : String,
  content : String,
) -> Result[Unit, String] {
  let data = @utf8.encode(content[:])
  try {
    @fs.write_file(path[:], data[:], permission=0o600)
    let path_bytes = @utf8.encode(path[:])
    ignore(chmod_0600_ffi(path_bytes, path_bytes.length()))
    Ok(())
  } catch {
    err => Err(err.to_string())
  }
}

///|
#borrow(cmd_buf)
extern "C" fn exec_command_ffi(cmd_buf : Bytes, cmd_len : Int32) -> Int32 = "moonleak_exec_command"

///|
/// Execute a shell command on the native host and return its normalized exit code.
fn exec_shell_command(cmd : String) -> Int32 {
  let bytes = @utf8.encode(cmd[:])
  exec_command_ffi(bytes, bytes.length())
}
