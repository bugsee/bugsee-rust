/*
 * The lifecycle table of the header, driven from C: every call from every state.
 * The two transient states (LAUNCHING, STOPPING) are reached from a second
 * thread, and a stop made during a launch is required to be seen.
 *
 * Usage: lifecycle DATA_DIR
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bugsee.h"

#ifdef _WIN32
#include <windows.h>
typedef HANDLE thread_t;
static DWORD WINAPI trampoline(LPVOID f) {
  ((void (*)(void))f)();
  return 0;
}
static thread_t start(void (*f)(void)) {
  thread_t t = CreateThread(NULL, 0, trampoline, (LPVOID)f, 0, NULL);
  if (t == NULL) exit(3);
  return t;
}
static void join(thread_t t) {
  if (WaitForSingleObject(t, 60000) != WAIT_OBJECT_0) exit(4);
  CloseHandle(t);
}
#else
#include <pthread.h>
typedef pthread_t thread_t;
static void (*entry)(void);
static void *trampoline(void *unused) {
  (void)unused;
  entry();
  return NULL;
}
static thread_t start(void (*f)(void)) {
  thread_t t;
  entry = f;
  if (pthread_create(&t, NULL, trampoline, NULL) != 0) exit(3);
  return t;
}
static void join(thread_t t) {
  if (pthread_join(t, NULL) != 0) exit(4);
}
#endif

#define CHECK(got, want)                                                      \
  do {                                                                        \
    long g_ = (long)(got), w_ = (long)(want);                                 \
    if (g_ != w_) fail(__LINE__, #got, g_, w_);                               \
  } while (0)

static void fail(int line, const char *what, long got, long want) {
  char message[512];
  bugsee_last_error(message, sizeof message);
  printf("lifecycle.c:%d: %s is %ld, want %ld (state %d; last error: %s)\n", line, what, got,
         want, (int)bugsee_state(), message);
  exit(1);
}

static BugseeOptions *options;
static volatile int transition_status;

static void set_text(const char *key, const char *value) {
  CHECK(bugsee_options_set_string(options, key, BUGSEE_NTS, value, BUGSEE_NTS), BUGSEE_STATUS_OK);
}

static BugseeStatus launch(void) { return bugsee_launch(options); }
static BugseeStatus early(void) { return bugsee_start_early(options); }
static void launch_there(void) { transition_status = bugsee_launch(options); }
static void stop_there(void) { transition_status = bugsee_stop(); }

static BugseeStatus set_attribute(const char *key, const char *value, int32_t type) {
  return bugsee_set_attribute(key, BUGSEE_NTS, value, BUGSEE_NTS, type);
}

static BugseeStatus clear_attribute(const char *key) {
  return bugsee_clear_attribute(key, BUGSEE_NTS);
}

static BugseeStatus info(int32_t what, char *buf, size_t cap) {
  size_t length = 1234;
  BugseeStatus status = bugsee_get_info(what, buf, cap, &length);
  if (status == BUGSEE_STATUS_OK) CHECK(length, strlen(buf));
  return status;
}

static void storage(BugseeStatus want, uint32_t flags) {
  uint32_t got = 77;
  CHECK(bugsee_storage_status(&got), want);
  CHECK(got, flags);
}

static const uint32_t ON_DISK = BUGSEE_STORAGE_DISK | BUGSEE_STORAGE_CRASH_RECOVERY;

/* What every state answers alike. */
static void always(void) {
  char buf[4096];
  int32_t unknown[] = {BUGSEE_INFO_DEVICE_ID,         BUGSEE_INFO_SESSION_ID,
                       BUGSEE_INFO_ATTRIBUTES,        BUGSEE_INFO_OPTIONS_EFFECTIVE,
                       BUGSEE_INFO_OPTIONS_HOST,      0,
                       99};
  size_t i, length;
  CHECK(info(BUGSEE_INFO_VERSION, buf, sizeof buf), BUGSEE_STATUS_OK);
  CHECK(strcmp(buf, bugsee_version()), 0);
  CHECK(info(BUGSEE_INFO_BUILD, buf, sizeof buf), BUGSEE_STATUS_OK);
  CHECK(info(BUGSEE_INFO_USER_IDENTIFIER, buf, sizeof buf), BUGSEE_STATUS_OK);
  CHECK(info(BUGSEE_INFO_STATS, buf, sizeof buf), BUGSEE_STATUS_OK);
  CHECK(strstr(buf, "\"reports_suppressed\"") != NULL, 1);
  for (i = 0; i < sizeof unknown / sizeof unknown[0]; i++)
    CHECK(info(unknown[i], buf, sizeof buf), BUGSEE_STATUS_UNSUPPORTED);
  CHECK(bugsee_get_info(BUGSEE_INFO_VERSION, buf, sizeof buf, NULL),
        BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(bugsee_get_info(BUGSEE_INFO_VERSION, NULL, 0, &length), BUGSEE_STATUS_OK);
  CHECK(bugsee_get_info(BUGSEE_INFO_DATA_DIR, NULL, 8, &length), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(length, strlen(bugsee_version()));
  CHECK(bugsee_storage_status(NULL), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(bugsee_launch(NULL), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(bugsee_start_early(NULL), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(set_attribute("always", "1", BUGSEE_VALUE_TEXT), BUGSEE_STATUS_OK);
  CHECK(bugsee_set_user_identifier("someone", BUGSEE_NTS), BUGSEE_STATUS_OK);
  CHECK(info(BUGSEE_INFO_USER_IDENTIFIER, buf, sizeof buf), BUGSEE_STATUS_OK);
  CHECK(strcmp(buf, "someone"), 0);
}

static void stopped(void) {
  char buf[4096];
  CHECK(bugsee_state(), BUGSEE_STATE_STOPPED);
  always();
  CHECK(bugsee_flush(10), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_shutdown(10), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_stop(), BUGSEE_STATUS_NOOP);
  CHECK(bugsee_pause(), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_resume(), BUGSEE_STATUS_NOT_LAUNCHED);
  storage(BUGSEE_STATUS_NOT_LAUNCHED, 0);
  CHECK(info(BUGSEE_INFO_DATA_DIR, buf, sizeof buf), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(buf[0], 0);
  CHECK(info(BUGSEE_INFO_HOST, buf, sizeof buf), BUGSEE_STATUS_NOT_LAUNCHED);
  /* No store is armed: a removal is recorded, whatever the key. */
  CHECK(clear_attribute("never set"), BUGSEE_STATUS_OK);
}

static void armed(const char *data_dir) {
  char buf[4096];
  storage(BUGSEE_STATUS_OK, ON_DISK);
  CHECK(info(BUGSEE_INFO_DATA_DIR, buf, sizeof buf), BUGSEE_STATUS_OK);
  CHECK(strstr(buf, data_dir) != NULL || strstr(data_dir, buf) != NULL, 1);
  CHECK(info(BUGSEE_INFO_HOST, buf, sizeof buf), BUGSEE_STATUS_OK);
  CHECK(strstr(buf, "\"language\":\"c\"") != NULL, 1);
  CHECK(set_attribute("armed", "[1,2]", BUGSEE_VALUE_JSON), BUGSEE_STATUS_OK);
  CHECK(clear_attribute("armed"), BUGSEE_STATUS_OK);
  CHECK(clear_attribute("armed"), BUGSEE_STATUS_NOOP);
}

static void in_early(const char *data_dir) {
  CHECK(bugsee_state(), BUGSEE_STATE_EARLY);
  always();
  armed(data_dir);
  CHECK(early(), BUGSEE_STATUS_NOOP);
  CHECK(bugsee_flush(10), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_pause(), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_resume(), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_state(), BUGSEE_STATE_EARLY);
}

static void in_launched(const char *data_dir) {
  CHECK(bugsee_state(), BUGSEE_STATE_LAUNCHED);
  always();
  armed(data_dir);
  CHECK(launch(), BUGSEE_STATUS_ALREADY_LAUNCHED);
  CHECK(early(), BUGSEE_STATUS_NOOP);
  CHECK(bugsee_pause(), BUGSEE_STATUS_OK);
  CHECK(bugsee_pause(), BUGSEE_STATUS_NOOP);
  CHECK(set_attribute("paused", "still taken", BUGSEE_VALUE_TEXT), BUGSEE_STATUS_OK);
  CHECK(bugsee_resume(), BUGSEE_STATUS_OK);
  CHECK(bugsee_resume(), BUGSEE_STATUS_NOOP);
  CHECK(bugsee_flush(10000), BUGSEE_STATUS_OK);
  CHECK(bugsee_state(), BUGSEE_STATE_LAUNCHED);
}

static void in_ended(const char *data_dir) {
  CHECK(bugsee_state(), BUGSEE_STATE_ENDED);
  always();
  armed(data_dir);
  CHECK(early(), BUGSEE_STATUS_NOOP);
  CHECK(bugsee_flush(10), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_shutdown(10), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_pause(), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_resume(), BUGSEE_STATUS_NOT_LAUNCHED);
  CHECK(bugsee_state(), BUGSEE_STATE_ENDED);
}

static void limits(void) {
  static char big[BUGSEE_LIMIT_ATTRIBUTE_VALUE + 2];
  char key[16];
  int i, taken = 0;
  BugseeStatus status = BUGSEE_STATUS_OK;
  CHECK(bugsee_clear_attributes(), BUGSEE_STATUS_OK);
  memset(big, 'x', BUGSEE_LIMIT_ATTRIBUTE_VALUE + 1);
  CHECK(set_attribute("big", big, BUGSEE_VALUE_TEXT), BUGSEE_STATUS_LIMIT_EXCEEDED);
  big[BUGSEE_LIMIT_ATTRIBUTE_VALUE] = 0;
  CHECK(set_attribute("big", big, BUGSEE_VALUE_TEXT), BUGSEE_STATUS_OK);
  CHECK(bugsee_clear_attributes(), BUGSEE_STATUS_OK);
  /* 5 bytes of key and 1024 of value: 24 fit in 25600, not 25. */
  for (i = 0; i < 30 && status == BUGSEE_STATUS_OK; i++) {
    sprintf(key, "k%04d", i);
    status = set_attribute(key, big, BUGSEE_VALUE_TEXT);
    if (status == BUGSEE_STATUS_OK) taken++;
  }
  CHECK(status, BUGSEE_STATUS_LIMIT_EXCEEDED);
  CHECK(taken, BUGSEE_LIMIT_ATTRIBUTES_TOTAL / (BUGSEE_LIMIT_ATTRIBUTE_VALUE + 5));
  /* The one it had stays, and may be set again. */
  CHECK(set_attribute("k0000", big, BUGSEE_VALUE_TEXT), BUGSEE_STATUS_OK);
  CHECK(bugsee_clear_attributes(), BUGSEE_STATUS_OK);
  CHECK(set_attribute("", "x", BUGSEE_VALUE_TEXT), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(set_attribute("k", "x", 0), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(set_attribute("k", "{", BUGSEE_VALUE_JSON), BUGSEE_STATUS_DEGRADED);
  CHECK(bugsee_set_attribute("k", BUGSEE_NTS, NULL, 0, BUGSEE_VALUE_TEXT),
        BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(bugsee_clear_attribute(NULL, 0), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(bugsee_set_user_identifier(NULL, 0), BUGSEE_STATUS_OK);
}

static void settled_states(const char *data_dir) {
  stopped();
  /* EARLY: stopped, launched, shut down. */
  CHECK(early(), BUGSEE_STATUS_OK);
  in_early(data_dir);
  CHECK(bugsee_stop(), BUGSEE_STATUS_OK);
  stopped();
  CHECK(early(), BUGSEE_STATUS_OK);
  CHECK(bugsee_shutdown(5000), BUGSEE_STATUS_OK);
  in_ended(data_dir);
  CHECK(bugsee_stop(), BUGSEE_STATUS_OK);
  CHECK(early(), BUGSEE_STATUS_OK);
  CHECK(launch(), BUGSEE_STATUS_OK);
  /* LAUNCHED: stopped, shut down. */
  in_launched(data_dir);
  limits();
  CHECK(bugsee_stop(), BUGSEE_STATUS_OK);
  stopped();
  CHECK(launch(), BUGSEE_STATUS_OK);
  CHECK(bugsee_shutdown(5000), BUGSEE_STATUS_OK);
  /* ENDED: launched again, disarmed. */
  in_ended(data_dir);
  CHECK(launch(), BUGSEE_STATUS_OK);
  in_launched(data_dir);
  CHECK(bugsee_shutdown(5000), BUGSEE_STATUS_OK);
  CHECK(bugsee_stop(), BUGSEE_STATUS_OK);
  stopped();
}

enum call {
  CALL_STOP,
  CALL_LAUNCH,
  CALL_EARLY,
  CALL_SHUTDOWN,
  CALL_FLUSH,
  CALL_PAUSE,
  CALL_SCOPE,
  CALLS
};

static const char *const NAMES[CALLS] = {"stop",  "launch", "start_early", "shutdown",
                                         "flush", "pause",  "scope"};

static BugseeStatus make(int call) {
  uint32_t flags;
  char buf[256];
  switch (call) {
    case CALL_STOP: return bugsee_stop();
    case CALL_LAUNCH: return launch();
    case CALL_EARLY: return early();
    case CALL_SHUTDOWN: return bugsee_shutdown(5000);
    case CALL_FLUSH: return bugsee_flush(5000);
    case CALL_PAUSE: return bugsee_pause();
    default:
      bugsee_storage_status(&flags);
      info(BUGSEE_INFO_HOST, buf, sizeof buf);
      return set_attribute("raced", "x", BUGSEE_VALUE_TEXT);
  }
}

#define EITHER(got, a, b)                                                     \
  do {                                                                        \
    if ((got) != (a)) CHECK(got, b);                                          \
  } while (0)

/* Starts the transition on another thread and makes `call` once `during` is
   seen. Returns whether it was seen. */
static int race(void (*transition)(void), int32_t from, int32_t during, int call,
                BugseeStatus *got) {
  time_t deadline = time(NULL) + 30;
  int32_t now;
  thread_t thread = start(transition);
  while ((now = bugsee_state()) == from)
    if (time(NULL) > deadline) fail(__LINE__, "the transition did not begin", now, during);
  if (now == during) *got = make(call);
  join(thread);
  return now == during;
}

static void during_launching(void) {
  int call, round;
  for (call = 0; call < CALLS; call++) {
    int seen = 0, noted = 0;
    /* A stop is repeated until one is noted by a launch still running. */
    for (round = 0; round < 3000 && (seen < 5 || (call == CALL_STOP && noted < 3)); round++) {
      BugseeStatus got = 0;
      int32_t after;
      if (!race(launch_there, BUGSEE_STATE_STOPPED, BUGSEE_STATE_LAUNCHING, call, &got)) {
        CHECK(transition_status, BUGSEE_STATUS_OK);
        bugsee_stop();
        continue;
      }
      seen++;
      after = bugsee_state();
      switch (call) {
        case CALL_STOP:
          CHECK(got, BUGSEE_STATUS_OK);
          EITHER(transition_status, BUGSEE_STATUS_OK, BUGSEE_STATUS_INVALID_STATE);
          if (transition_status == BUGSEE_STATUS_INVALID_STATE) noted++;
          CHECK(after, BUGSEE_STATE_STOPPED);
          break;
        case CALL_LAUNCH:
          CHECK(got, BUGSEE_STATUS_ALREADY_LAUNCHED);
          CHECK(transition_status, BUGSEE_STATUS_OK);
          CHECK(after, BUGSEE_STATE_LAUNCHED);
          break;
        case CALL_EARLY:
          CHECK(got, BUGSEE_STATUS_NOOP);
          CHECK(transition_status, BUGSEE_STATUS_OK);
          CHECK(after, BUGSEE_STATE_LAUNCHED);
          break;
        case CALL_SHUTDOWN:
          CHECK(got, BUGSEE_STATUS_OK);
          EITHER(transition_status, BUGSEE_STATUS_OK, BUGSEE_STATUS_INVALID_STATE);
          CHECK(after, BUGSEE_STATE_ENDED);
          break;
        case CALL_FLUSH:
        case CALL_PAUSE:
          EITHER(got, BUGSEE_STATUS_NOT_LAUNCHED, BUGSEE_STATUS_OK);
          CHECK(transition_status, BUGSEE_STATUS_OK);
          CHECK(after, BUGSEE_STATE_LAUNCHED);
          break;
        default:
          CHECK(got, BUGSEE_STATUS_OK);
          CHECK(transition_status, BUGSEE_STATUS_OK);
          CHECK(after, BUGSEE_STATE_LAUNCHED);
          break;
      }
      bugsee_stop();
      CHECK(bugsee_state(), BUGSEE_STATE_STOPPED);
    }
    printf("lifecycle: %s during LAUNCHING: seen %d times%s\n", NAMES[call], seen,
           call == CALL_STOP ? (noted ? ", noted by the launch" : ", never noted") : "");
    CHECK(seen > 0, 1);
    if (call == CALL_STOP) CHECK(noted > 0, 1);
  }
}

static void during_stopping(void) {
  int call, round;
  for (call = 0; call < CALLS; call++) {
    int seen = 0;
    for (round = 0; round < 3000 && seen < 5; round++) {
      BugseeStatus got = 0;
      int32_t after;
      CHECK(launch(), BUGSEE_STATUS_OK);
      if (!race(stop_there, BUGSEE_STATE_LAUNCHED, BUGSEE_STATE_STOPPING, call, &got)) {
        CHECK(transition_status, BUGSEE_STATUS_OK);
        continue;
      }
      seen++;
      after = bugsee_state();
      CHECK(transition_status, BUGSEE_STATUS_OK);
      switch (call) {
        case CALL_STOP:
          CHECK(got, BUGSEE_STATUS_NOOP);
          CHECK(after, BUGSEE_STATE_STOPPED);
          break;
        case CALL_LAUNCH:
          /* Refused while stopping; taken if the stop was already over. */
          EITHER(got, BUGSEE_STATUS_INVALID_STATE, BUGSEE_STATUS_OK);
          CHECK(after, got == BUGSEE_STATUS_OK ? BUGSEE_STATE_LAUNCHED : BUGSEE_STATE_STOPPED);
          break;
        case CALL_EARLY:
          EITHER(got, BUGSEE_STATUS_INVALID_STATE, BUGSEE_STATUS_OK);
          CHECK(after, got == BUGSEE_STATUS_OK ? BUGSEE_STATE_EARLY : BUGSEE_STATE_STOPPED);
          break;
        case CALL_SHUTDOWN:
        case CALL_FLUSH:
        case CALL_PAUSE:
          CHECK(got, BUGSEE_STATUS_NOT_LAUNCHED);
          CHECK(after, BUGSEE_STATE_STOPPED);
          break;
        default:
          CHECK(got, BUGSEE_STATUS_OK);
          CHECK(after, BUGSEE_STATE_STOPPED);
          break;
      }
      bugsee_stop();
      CHECK(bugsee_state(), BUGSEE_STATE_STOPPED);
    }
    printf("lifecycle: %s during STOPPING: seen %d times\n", NAMES[call], seen);
    CHECK(seen > 0, 1);
  }
}

int main(int argc, char **argv) {
  if (argc != 2) {
    printf("usage: %s DATA_DIR\n", argv[0]);
    return 2;
  }
  CHECK(bugsee_options_new(BUGSEE_ABI_VERSION, &options), BUGSEE_STATUS_OK);
  CHECK(launch(), BUGSEE_STATUS_INVALID_ARGUMENT); /* no token yet */
  CHECK(early(), BUGSEE_STATUS_INVALID_ARGUMENT);
  CHECK(bugsee_state(), BUGSEE_STATE_STOPPED);
  set_text(BUGSEE_OPTION_APP_TOKEN, "test-token");
  /* Nothing listens there: no test talks to a server. */
  set_text(BUGSEE_OPTION_ENDPOINT, "http://127.0.0.1:9");
  set_text(BUGSEE_OPTION_DATA_DIR, argv[1]);
  set_text(BUGSEE_OPTION_HOST_LANGUAGE, "c");
  settled_states(argv[1]);
  during_launching();
  during_stopping();
  bugsee_options_free(options);
  printf("lifecycle: ok\n");
  return 0;
}
