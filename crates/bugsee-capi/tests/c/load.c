/* A host that loads the library at run time, uses it from threads of its own and
   unloads it (PHP FFI, ctypes and the JVM all may). This program is not linked
   against the library, so the unload is a real one where the platform does one.
   Usage: load LIBRARY [expect-unload]

   A: the thread that used the library has ended before the unload.
   B: the thread is still running at the unload and ends afterwards (its per-thread
      state of the library must not be touched after the library is gone).
   C: after a status call that is built (`bugsee_options_new`, refused or not) the
      library stays, on every platform.
   With expect-unload the library must really be gone after A (glibc and Windows
   unload; musl and macOS keep a library that has per-thread state). */
#ifndef _GNU_SOURCE
#  define _GNU_SOURCE /* RTLD_NOLOAD and usleep under -std=c99 on glibc */
#endif
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#  include <windows.h>
typedef HMODULE Lib;
static Lib lib_open(const char *p) { return LoadLibraryA(p); }
static void *lib_sym(Lib l, const char *n) { return (void *)GetProcAddress(l, n); }
static int lib_close(Lib l) { return FreeLibrary(l) != 0; }
static int lib_loaded(const char *p) { return GetModuleHandleA(p) != NULL; }
static void pause_ms(unsigned ms) { Sleep(ms); }
typedef HANDLE Thread;
#  define THREAD_FN DWORD WINAPI
#  define THREAD_RET 0
static Thread thread_start(DWORD(WINAPI *fn)(LPVOID)) { return CreateThread(NULL, 0, fn, NULL, 0, NULL); }
static void thread_join(Thread t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); }
#else
#  include <dlfcn.h>
#  include <pthread.h>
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
typedef pthread_t Thread;
#  define THREAD_FN void *
#  define THREAD_RET NULL
static Thread thread_start(void *(*fn)(void *)) {
  pthread_t t;
  if (pthread_create(&t, NULL, fn, NULL) != 0) memset(&t, 0, sizeof t);
  return t;
}
static void thread_join(Thread t) { pthread_join(t, NULL); }
#endif

static int failures;
#define CHECK(cond)                                         \
  do {                                                      \
    if (!(cond)) {                                          \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      failures++;                                           \
    }                                                       \
  } while (0)

/* A function that is not built yet: it records a failure for the calling thread
   and keeps nothing else, so it does not pin the library as a working call does. */
static int (*volatile refused_fn)(void);
static volatile int used, release;
static volatile int result;

static THREAD_FN worker(
#ifdef _WIN32
    LPVOID arg
#else
    void *arg
#endif
) {
  (void)arg;
  result = refused_fn(); /* leaves per-thread state of the library behind */
  used = 1;
  while (!release) pause_ms(5);
  return THREAD_RET;
}

int main(int argc, char **argv) {
  Lib lib;
  Thread t;
  int i;
  if (argc < 2) return 2;

  /* A, repeated: use from a thread that ends, unload. */
  for (i = 0; i < 3; i++) {
    lib = lib_open(argv[1]);
    CHECK(lib != NULL);
    if (!lib) return 1;
    *(void **)(&refused_fn) = lib_sym(lib, "bugsee_prepare_current_thread");
    CHECK(refused_fn != NULL);
    used = 0;
    release = 1; /* the worker ends at once */
    t = thread_start(worker);
    thread_join(t);
    CHECK(used == 1 && result == -5);
    CHECK(lib_close(lib));
  }
  printf("unloaded after the thread ended: %s\n", lib_loaded(argv[1]) ? "no (the platform keeps it)" : "yes");
  if (argc > 2 && strcmp(argv[2], "expect-unload") == 0) CHECK(!lib_loaded(argv[1]));

  /* B: unload while the thread that used the library is still running. */
  lib = lib_open(argv[1]);
  CHECK(lib != NULL);
  if (!lib) return 1;
  *(void **)(&refused_fn) = lib_sym(lib, "bugsee_prepare_current_thread");
  used = 0;
  release = 0;
  t = thread_start(worker);
  for (i = 0; i < 2000 && !used; i++) pause_ms(2);
  CHECK(used == 1);
  CHECK(lib_close(lib));
  release = 1;
  thread_join(t);
  printf("thread ended after the unload\n");

  /* C: a call that returns a status and keeps something pins the library, so that
     a host that drops its last handle does not take the library's state with it. */
  {
    int (*options_new)(unsigned, void **);
    void (*options_free)(void *);
    void *options = NULL;
    lib = lib_open(argv[1]);
    CHECK(lib != NULL);
    if (!lib) return 1;
    *(void **)(&options_new) = lib_sym(lib, "bugsee_options_new");
    *(void **)(&options_free) = lib_sym(lib, "bugsee_options_free");
    CHECK(options_new != NULL && options_free != NULL);
    /* A call that fails counts too: refused for another ABI major. */
    CHECK(options_new(0x00020000u, &options) == -4 && options == NULL);
    options_free(options);
    CHECK(lib_close(lib));
    CHECK(lib_loaded(argv[1]));
    printf("stays loaded after a status call: %s\n", lib_loaded(argv[1]) ? "yes" : "NO");
  }

  if (failures == 0) printf("load: ok\n");
  return failures == 0 ? 0 : 1;
}
