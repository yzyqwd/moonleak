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
