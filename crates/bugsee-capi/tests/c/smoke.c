/* A C program that uses the library the way a host does. Built against the real
   shared library or against the static object by scripts/capi-check.sh.
   With -DSMOKE_RESOLVE it also loads the shared library by path and resolves
   every name of the export list given as the first argument. */
#include <stdio.h>
#include <string.h>

#include "bugsee.h"

#ifdef SMOKE_RESOLVE
#  ifdef _WIN32
#    include <windows.h>
#  else
#    include <dlfcn.h>
#  endif
#endif

static int failures;
#define CHECK(cond)                                                       \
  do {                                                                    \
    if (!(cond)) {                                                        \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
      failures++;                                                         \
    }                                                                     \
  } while (0)

int main(int argc, char **argv) {
  int32_t cap;
  char buf[8];

  CHECK(bugsee_abi_version() == BUGSEE_ABI_VERSION);
  CHECK(bugsee_version() != NULL && bugsee_version()[0] != '\0');
  for (cap = -2; cap < 64; cap++) CHECK(bugsee_has_capability(cap) == 0);

  CHECK(strcmp(bugsee_status_name(BUGSEE_STATUS_OK), "OK") == 0);
  CHECK(strcmp(bugsee_status_name(BUGSEE_STATUS_UNSUPPORTED), "UNSUPPORTED") == 0);
  CHECK(strcmp(bugsee_status_name(BUGSEE_STATUS_INTERNAL), "INTERNAL") == 0);
  CHECK(strcmp(bugsee_status_name(12345), "UNKNOWN") == 0);

  memset(buf, 'x', sizeof buf);
  CHECK(bugsee_last_error(buf, sizeof buf) == 0 && buf[0] == '\0');
  CHECK(bugsee_last_error(NULL, 0) == 0);

  /* Everything else is exported and says so. */
  {
    BugseeOptions *options = (BugseeOptions *)(size_t)16; /* not NULL: it must be written */
    intptr_t handle = 99;
    size_t out_len = 99;
    char text[4];
    memset(text, 'x', sizeof text);
    CHECK(bugsee_options_new(BUGSEE_ABI_VERSION, &options) == BUGSEE_STATUS_UNSUPPORTED);
    CHECK(options == NULL);
    CHECK(bugsee_dispatch_handle(&handle) == BUGSEE_STATUS_UNSUPPORTED && handle == -1);
    CHECK(bugsee_get_info(BUGSEE_INFO_VERSION, text, sizeof text, &out_len) == BUGSEE_STATUS_UNSUPPORTED);
    CHECK(out_len == 0 && text[0] == '\0');
    CHECK(bugsee_stop() == BUGSEE_STATUS_UNSUPPORTED);
    CHECK(bugsee_log(BUGSEE_LEVEL_INFO, "x", 1) == BUGSEE_STATUS_UNSUPPORTED);
    CHECK(bugsee_state() == BUGSEE_STATE_STOPPED);
  }

#ifdef SMOKE_RESOLVE
  if (argc >= 3) {
    FILE *list = fopen(argv[1], "r");
    char name[128];
    int n = 0;
#  ifdef _WIN32
    HMODULE lib = LoadLibraryA(argv[2]);
#  else
    void *lib = dlopen(argv[2], RTLD_NOW);
#  endif
    CHECK(list != NULL);
    CHECK(lib != NULL);
    while (list && lib && fgets(name, sizeof name, list)) {
      name[strcspn(name, "\r\n")] = '\0';
      if (name[0] == '\0') continue;
#  ifdef _WIN32
      CHECK((void *)GetProcAddress(lib, name) != NULL);
#  else
      CHECK(dlsym(lib, name) != NULL);
#  endif
      n++;
    }
    CHECK(n > 0);
    printf("resolved %d exports\n", n);
    if (list) fclose(list);
  }
#else
  (void)argc;
  (void)argv;
#endif

  if (failures == 0) printf("smoke: ok\n");
  return failures == 0 ? 0 : 1;
}
