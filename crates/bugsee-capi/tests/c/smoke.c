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
  for (cap = -2; cap < 64; cap++) {
    /* The native handlers, the early start and the built-in HTTP client. */
    int claimed = cap == BUGSEE_CAP_NATIVE_CRASH || cap == BUGSEE_CAP_EARLY_START ||
                  cap == BUGSEE_CAP_BUILTIN_TRANSPORT;
    CHECK(bugsee_has_capability(cap) == claimed);
  }

  CHECK(strcmp(bugsee_status_name(BUGSEE_STATUS_OK), "OK") == 0);
  CHECK(strcmp(bugsee_status_name(BUGSEE_STATUS_UNSUPPORTED), "UNSUPPORTED") == 0);
  CHECK(strcmp(bugsee_status_name(BUGSEE_STATUS_INTERNAL), "INTERNAL") == 0);
  CHECK(strcmp(bugsee_status_name(12345), "UNKNOWN") == 0);

  memset(buf, 'x', sizeof buf);
  CHECK(bugsee_last_error(buf, sizeof buf) == 0 && buf[0] == '\0');
  CHECK(bugsee_last_error(NULL, 0) == 0);

  /* Options: made, set by key, read back, freed. */
  {
    BugseeOptions *options = (BugseeOptions *)(size_t)16; /* not NULL: it must be written */
    char text[64];
    size_t out_len = 99;
    uint32_t skipped = 99;

    CHECK(bugsee_options_new(0x00020000u, &options) == BUGSEE_STATUS_ABI_MISMATCH);
    CHECK(options == NULL);
    CHECK(bugsee_last_error(NULL, 0) > 0);
    CHECK(bugsee_options_new(BUGSEE_ABI_VERSION, &options) == BUGSEE_STATUS_OK);
    CHECK(options != NULL);
    CHECK(bugsee_options_set_string(options, BUGSEE_OPTION_APP_TOKEN, BUGSEE_NTS, "token", BUGSEE_NTS) ==
          BUGSEE_STATUS_OK);
    CHECK(bugsee_options_set_bool(options, BUGSEE_OPTION_APP_DEBUG, BUGSEE_NTS, 7) == BUGSEE_STATUS_OK);
    CHECK(bugsee_options_set_int(options, BUGSEE_OPTION_CRASH_SIGNALS, BUGSEE_NTS,
                                 BUGSEE_CRASH_SIGNAL_ALL | BUGSEE_CRASH_SIGNAL_QUIT) == BUGSEE_STATUS_OK);
    CHECK(bugsee_options_set_int(options, BUGSEE_OPTION_CRASH_SIGNALS, BUGSEE_NTS,
                                 BUGSEE_CRASH_SIGNAL_DEFAULT | BUGSEE_CRASH_SIGNAL_ABRT) ==
          BUGSEE_STATUS_INVALID_ARGUMENT);
    CHECK(bugsee_options_set_double(options, BUGSEE_OPTION_SAMPLE_RATE, BUGSEE_NTS, 0.5) == BUGSEE_STATUS_OK);
    CHECK(bugsee_options_set_bool(options, "com.bugsee.option.nope", BUGSEE_NTS, 1) ==
          BUGSEE_STATUS_UNKNOWN_KEY);
    CHECK(bugsee_options_set_bool(options, BUGSEE_OPTION_APP_TOKEN, BUGSEE_NTS, 1) ==
          BUGSEE_STATUS_TYPE_MISMATCH);
    CHECK(bugsee_options_set_int(options, BUGSEE_OPTION_TRANSPORT_TIMEOUT, BUGSEE_NTS, 5000) ==
          BUGSEE_STATUS_UNSUPPORTED);
    CHECK(bugsee_options_set_json(options, "{\"com.bugsee.option.config.duration\":30,\"x\":1}",
                                  BUGSEE_NTS, &skipped) == BUGSEE_STATUS_DEGRADED);
    CHECK(skipped == 1);
    CHECK(bugsee_options_get(options, BUGSEE_OPTION_DURATION, BUGSEE_NTS, text, sizeof text, &out_len) ==
          BUGSEE_STATUS_OK);
    CHECK(out_len == 2 && strcmp(text, "30") == 0);
    CHECK(bugsee_options_get(options, BUGSEE_OPTION_APP_TOKEN, BUGSEE_NTS, text, 4, &out_len) ==
          BUGSEE_STATUS_TRUNCATED);
    CHECK(out_len == 7 && strcmp(text, "\"to") == 0);
    CHECK(bugsee_options_get(options, BUGSEE_OPTION_APP_TOKEN, BUGSEE_NTS, NULL, 0, &out_len) ==
          BUGSEE_STATUS_OK);
    CHECK(out_len == 7);
    bugsee_options_free(options);
    bugsee_options_free(NULL);
  }

  /* Everything else is exported and says so. */
  {
    intptr_t handle = 99;
    size_t out_len = 99;
    char text[4];
    memset(text, 'x', sizeof text);
    CHECK(bugsee_dispatch_handle(&handle) == BUGSEE_STATUS_UNSUPPORTED && handle == -1);
    CHECK(bugsee_get_info(BUGSEE_INFO_DEVICE_ID, text, sizeof text, &out_len) == BUGSEE_STATUS_UNSUPPORTED);
    CHECK(out_len == 0 && text[0] == '\0');
    CHECK(bugsee_stop() == BUGSEE_STATUS_NOOP);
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
