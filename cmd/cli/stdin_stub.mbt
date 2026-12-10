///|
/// Fallback stub for non-native targets (wasm / wasm-gc / js).
fn read_stdin_to_string() -> String {
  ""
}

///|
fn write_stdout_exact(text : String) -> Unit {
  println(text)
}
