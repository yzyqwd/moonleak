#include "moonbit.h"
#include <stdio.h>
#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#endif

MOONBIT_FFI_EXPORT int32_t moonleak_read_stdin(moonbit_bytes_t buf, int32_t len) {
#ifdef _WIN32
  _setmode(_fileno(stdin), _O_BINARY);
#endif
  if (len <= 0) {
    return 0;
  }
  size_t n = fread(buf, 1, (size_t)len, stdin);
  return (int32_t)n;
}

MOONBIT_FFI_EXPORT void moonleak_write_stdout(moonbit_bytes_t buf, int32_t len) {
#ifdef _WIN32
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  if (len > 0) {
    fwrite(buf, 1, (size_t)len, stdout);
    fflush(stdout);
  }
}
