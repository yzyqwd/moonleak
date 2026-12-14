///|
/// Fallback stubs for non-native targets (wasm / wasm-gc / js).
fn read_stdin_to_string() -> String {
  ""
}

///|
fn write_stdout_exact(text : String) -> Unit {
  println(text)
}

///|
fn write_stderr_line(msg : String) -> Unit {
  println(msg)
}

///|
fn os_random_bytes(_len : Int32) -> Bytes? {
  None
}

///|
fn write_vault_file_secure(
  path : String,
  content : String,
) -> Result[Unit, String] {
  try {
    @fs.write_string_to_file(path, content)
    Ok(())
  } catch {
    err => Err(io_err_msg(err))
  }
}

///|
fn exec_shell_command(_cmd : String) -> Int32 {
  -1
}
