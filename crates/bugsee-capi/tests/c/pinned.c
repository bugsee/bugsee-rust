/* A host that unloads the library right after an early start, or right after a
   launch and a stop. The library has threads and handlers of its own by then, so
   it must still be there, and the program must then exit as usual.

   Usage: pinned LIBRARY DATA_DIR early|launched|locked
   `locked` (Windows) launches and stops while this thread holds the loader lock,
   as a host does from its DllMain: no call may wait for ever for a thread that
   cannot start or exit meanwhile. */
#ifndef _GNU_SOURCE
#  define _GNU_SOURCE /* RTLD_NOLOAD under -std=c99 on glibc */
#endif
#include <stdio.h>
#include <string.h>

#include "bugsee.h"

#ifdef _WIN32
#  include <windows.h>
typedef HMODULE Lib;
static Lib lib_open(const char *p) { return LoadLibraryA(p); }
static void *lib_sym(Lib l, const char *n) { return (void *)GetProcAddress(l, n); }
static int lib_close(Lib l) { return FreeLibrary(l) != 0; }
static int lib_loaded(const char *p) { return GetModuleHandleA(p) != NULL; }
static void pause_ms(unsigned ms) { Sleep(ms); }
#else
#  include <dlfcn.h>
#  include <unistd.h>
typedef void *Lib;
static Lib lib_open(const char *p) { return dlopen(p, RTLD_NOW); }
static void *lib_sym(Lib l, const char *n) { return dlsym(l, n); }
static int lib_close(Lib l) { return dlclose(l) == 0; }
static int lib_loaded(const char *p) {
  void *h = dlopen(p, RTLD_NOW | RTLD_NOLOAD);
  if (h) dlclose(h);
  return h != NULL;
}
static void pause_ms(unsigned ms) { usleep(ms * 1000u); }
#endif

#define CHECK(cond)                                              \
  do {                                                           \
    if (!(cond)) {                                               \
      printf("pinned.c:%d: %s\n", __LINE__, #cond);              \
      return 1;                                                  \
    }                                                            \
  } while (0)

static BugseeStatus (BUGSEE_CALL *options_new)(uint32_t, BugseeOptions **);
static BugseeStatus (BUGSEE_CALL *set_string)(BugseeOptions *, const char *, size_t,
                                              const char *, size_t);
static BugseeStatus (BUGSEE_CALL *launch)(const BugseeOptions *);
static BugseeStatus (BUGSEE_CALL *start_early)(const BugseeOptions *);
static BugseeStatus (BUGSEE_CALL *stop)(void);

/* A function pointer out of an object pointer, without the cast C forbids. */
#define RESOLVE(into, name)                \
  do {                                     \
    void *symbol = lib_sym(lib, name);     \
    CHECK(symbol != NULL);                 \
    memcpy(&(into), &symbol, sizeof symbol); \
  } while (0)

int main(int argc, char **argv) {
  BugseeOptions *options = NULL;
  Lib lib;
  const char *mode;
  if (argc < 4) return 2;
  mode = argv[3];
  lib = lib_open(argv[1]);
  CHECK(lib != NULL);
  RESOLVE(options_new, "bugsee_options_new");
  RESOLVE(set_string, "bugsee_options_set_string");
  RESOLVE(launch, "bugsee_launch");
  RESOLVE(start_early, "bugsee_start_early");
  RESOLVE(stop, "bugsee_stop");
  CHECK(options_new(BUGSEE_ABI_VERSION, &options) == BUGSEE_STATUS_OK);
#define SET(key, value) \
  CHECK(set_string(options, key, BUGSEE_NTS, value, BUGSEE_NTS) == BUGSEE_STATUS_OK)
  SET(BUGSEE_OPTION_APP_TOKEN, "test-token");
  SET(BUGSEE_OPTION_ENDPOINT, "http://127.0.0.1:9");
  SET(BUGSEE_OPTION_DATA_DIR, argv[2]);

  if (strcmp(mode, "early") == 0) {
    CHECK(start_early(options) == BUGSEE_STATUS_OK);
  } else if (strcmp(mode, "launched") == 0) {
    CHECK(launch(options) == BUGSEE_STATUS_OK);
    CHECK(stop() == BUGSEE_STATUS_OK);
  } else {
#ifdef _WIN32
    typedef LONG(NTAPI * Lock)(ULONG, ULONG *, PVOID *);
    typedef LONG(NTAPI * Unlock)(ULONG, PVOID);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    Lock lock = (Lock)(void *)GetProcAddress(ntdll, "LdrLockLoaderLock");
    Unlock unlock = (Unlock)(void *)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    PVOID cookie = NULL;
    ULONGLONG began;
    CHECK(lock != NULL && unlock != NULL);
    /* Threads that run already: their stop has threads to wait for. */
    CHECK(launch(options) == BUGSEE_STATUS_OK);
    pause_ms(500);
    CHECK(lock(0, NULL, &cookie) == 0);
    began = GetTickCount64();
    CHECK(stop() == BUGSEE_STATUS_OK);
    printf("stop under the loader lock: %u ms\n", (unsigned)(GetTickCount64() - began));
    /* Threads that cannot start. */
    began = GetTickCount64();
    CHECK(launch(options) == BUGSEE_STATUS_OK);
    CHECK(stop() == BUGSEE_STATUS_OK);
    printf("launch and stop under the loader lock: %u ms\n",
           (unsigned)(GetTickCount64() - began));
    CHECK(unlock(0, cookie) == 0);
#else
    return 2;
#endif
  }

  CHECK(lib_close(lib));
  CHECK(lib_loaded(argv[1]));
  /* What runs on in the module has time to run into its absence. */
  pause_ms(300);
  printf("pinned %s: ok\n", mode);
  fflush(stdout);
  return 0;
}
