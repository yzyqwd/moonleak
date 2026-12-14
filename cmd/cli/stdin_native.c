#include "moonbit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <sys/wait.h>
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

MOONBIT_FFI_EXPORT void moonleak_write_stderr(moonbit_bytes_t buf, int32_t len) {
  if (len > 0) {
    fwrite(buf, 1, (size_t)len, stderr);
    fflush(stderr);
  }
}

MOONBIT_FFI_EXPORT int32_t moonleak_random_bytes(moonbit_bytes_t buf, int32_t len) {
  if (len <= 0) {
    return 0;
  }
#ifdef _WIN32
  typedef BOOLEAN (WINAPI *RtlGenRandomFn)(PVOID, ULONG);
  HMODULE advapi = LoadLibraryA("advapi32.dll");
  if (!advapi) {
    return -1;
  }
  RtlGenRandomFn fn = (RtlGenRandomFn)GetProcAddress(advapi, "SystemFunction036");
  int32_t ok = -1;
  if (fn && fn((PVOID)buf, (ULONG)len)) {
    ok = 0;
  }
  FreeLibrary(advapi);
  return ok;
#else
  FILE *f = fopen("/dev/urandom", "rb");
  if (!f) {
    return -1;
  }
  size_t total = 0;
  while (total < (size_t)len) {
    size_t n = fread(((unsigned char *)buf) + total, 1, (size_t)len - total, f);
    if (n == 0) {
      fclose(f);
      return -1;
    }
    total += n;
  }
  fclose(f);
  return 0;
#endif
}

MOONBIT_FFI_EXPORT int32_t moonleak_chmod_0600(moonbit_bytes_t path_buf, int32_t path_len) {
#ifdef _WIN32
  (void)path_buf;
  (void)path_len;
  return 0;
#else
  if (path_len <= 0 || path_len > 4096) {
    return -1;
  }
  char *cpath = (char *)malloc((size_t)path_len + 1);
  if (!cpath) {
    return -1;
  }
  memcpy(cpath, path_buf, (size_t)path_len);
  cpath[path_len] = '\0';
  int rc = chmod(cpath, 0600);
  free(cpath);
  return rc == 0 ? 0 : -1;
#endif
}

MOONBIT_FFI_EXPORT int32_t moonleak_exec_command(moonbit_bytes_t cmd_buf, int32_t cmd_len) {
  if (cmd_len <= 0 || cmd_len > 32768) {
    return -1;
  }
  char *ccmd = (char *)malloc((size_t)cmd_len + 1);
  if (!ccmd) {
    return -1;
  }
  memcpy(ccmd, cmd_buf, (size_t)cmd_len);
  ccmd[cmd_len] = '\0';
#ifdef _WIN32
  int wlen = MultiByteToWideChar(CP_UTF8, 0, ccmd, -1, NULL, 0);
  if (wlen <= 0) {
    free(ccmd);
    return -1;
  }
  wchar_t *wcmd = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
  if (!wcmd) {
    free(ccmd);
    return -1;
  }
  MultiByteToWideChar(CP_UTF8, 0, ccmd, -1, wcmd, wlen);
  free(ccmd);

  wchar_t comspec[MAX_PATH];
  const wchar_t fallback[] = L"cmd.exe";
  DWORD clen = GetEnvironmentVariableW(L"COMSPEC", comspec, MAX_PATH);
  if (clen == 0 || clen >= MAX_PATH) {
    clen = (DWORD)(sizeof(fallback) / sizeof(wchar_t) - 1);
    memcpy(comspec, fallback, (size_t)(clen + 1) * sizeof(wchar_t));
  }
  // Build: "<comspec>" /d /s /c "<wcmd>"
  // /s makes cmd.exe unconditionally strip only the outer quotes around <wcmd>,
  // preserving inner quotes, spaces, and parentheses like `Program Files (x86)`.
  const wchar_t mid[] = L"\" /d /s /c \"";
  size_t mid_len = sizeof(mid) / sizeof(wchar_t) - 1;
  size_t wcmd_len = (size_t)(wlen - 1);
  size_t total = 1 + (size_t)clen + mid_len + wcmd_len + 2;
  wchar_t *cmdline = (wchar_t *)malloc(total * sizeof(wchar_t));
  if (!cmdline) {
    free(wcmd);
    return -1;
  }
  size_t pos = 0;
  cmdline[pos++] = L'"';
  memcpy(cmdline + pos, comspec, (size_t)clen * sizeof(wchar_t));
  pos += (size_t)clen;
  memcpy(cmdline + pos, mid, mid_len * sizeof(wchar_t));
  pos += mid_len;
  memcpy(cmdline + pos, wcmd, wcmd_len * sizeof(wchar_t));
  pos += wcmd_len;
  cmdline[pos++] = L'"';
  cmdline[pos] = L'\0';
  free(wcmd);

  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  ZeroMemory(&si, sizeof(si));
  si.cb = sizeof(si);
  ZeroMemory(&pi, sizeof(pi));
  if (!CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
    free(cmdline);
    return -1;
  }
  free(cmdline);
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD exit_code = 0;
  BOOL got = GetExitCodeProcess(pi.hProcess, &exit_code);
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);
  return got ? (int32_t)exit_code : -1;
#else
  int rc = system(ccmd);
  free(ccmd);
  if (rc == -1) {
    return -1;
  }
  if (WIFEXITED(rc)) {
    return (int32_t)WEXITSTATUS(rc);
  }
  if (WIFSIGNALED(rc)) {
    return (int32_t)(128 + WTERMSIG(rc));
  }
  return (int32_t)rc;
#endif
}
