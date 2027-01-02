/* A C host of the probe DLL: loads it, makes the SDK's early start, then does
   what the case says. Usage: host DLL DATA_DIR CASE */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <signal.h>
#include <io.h>

#include <windows.h>
#include <tlhelp32.h>

int __cdecl _purecall(void);

typedef int(__cdecl *IntFn)(void);
typedef void(__cdecl *VoidFn)(void);
typedef int(__cdecl *StartFn)(const wchar_t *);

static volatile int *nowhere = NULL;
static HANDLE go;

static void fault(void) { *nowhere = 1; }

static DWORD WINAPI waiting_thread(LPVOID running) {
  SetEvent((HANDLE)running);
  WaitForSingleObject(go, INFINITE);
  fault();
  return 0;
}

#pragma warning(disable : 4717) /* recursive on all control paths: on purpose */
static int recurse(int n) {
  volatile char page[4096];
  page[0] = (char)n;
  return recurse(n + 1) + page[0];
}

typedef LONG(NTAPI *LockLoaderFn)(ULONG, ULONG *, ULONG_PTR *);
typedef LONG(NTAPI *UnlockLoaderFn)(ULONG, ULONG_PTR);

typedef LONG(NTAPI *QueryThreadFn)(HANDLE, int, PVOID, ULONG, PULONG);

/* Does the thread's start address lie in `module`? */
static int starts_in(DWORD id, HMODULE module) {
  QueryThreadFn query = (QueryThreadFn)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
  HANDLE thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, id);
  void *start = NULL;
  MEMORY_BASIC_INFORMATION info;
  int in = 0;
  if (!thread) return 0;
  if (query && query(thread, 9 /* Win32 start address */, &start, sizeof start, NULL) >= 0 &&
      VirtualQuery(start, &info, sizeof info) != 0)
    in = info.AllocationBase == (void *)module;
  CloseHandle(thread);
  return in;
}

/* The threads of this process that run code of `module` from their start. */
static int threads(HMODULE module) {
  THREADENTRY32 entry;
  int n = 0;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  entry.dwSize = sizeof entry;
  if (snap == INVALID_HANDLE_VALUE) return -1;
  if (Thread32First(snap, &entry)) {
    do {
      if (entry.th32OwnerProcessID == GetCurrentProcessId() &&
          starts_in(entry.th32ThreadID, module))
        n++;
    } while (Thread32Next(snap, &entry));
  }
  CloseHandle(snap);
  return n;
}

/* Where the DLL was, and who runs the host: for the report of a fault after
   the unload. */
static char *image_start, *image_end;
static DWORD main_thread;

static void remember_image(HMODULE dll) {
  IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)dll;
  IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((char *)dll + dos->e_lfanew);
  image_start = (char *)dll;
  image_end = image_start + nt->OptionalHeader.SizeOfImage;
  main_thread = GetCurrentThreadId();
}

static LONG WINAPI report_fault(EXCEPTION_POINTERS *e) {
  EXCEPTION_RECORD *r = e->ExceptionRecord;
  char *at = (char *)r->ExceptionAddress;
  if (r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)
    printf("fault: %s thread, at %p (%s, rva %lx), access %lu of %p\n",
           GetCurrentThreadId() == main_thread ? "main" : "another", (void *)at,
           at >= image_start && at < image_end ? "where the DLL was" : "elsewhere",
           (unsigned long)(at - image_start),
           (unsigned long)r->ExceptionInformation[0],
           (void *)r->ExceptionInformation[1]);
  return EXCEPTION_CONTINUE_SEARCH;
}

/* Wait until the one thread that starts in `module` has run and then stopped
   running, which is its wait: its cycle count is not zero and stands still.
   Nonzero if it got there. */
static int parked(HMODULE module) {
  THREADENTRY32 entry;
  HANDLE thread = NULL;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  ULONG64 before = 0, now = 0;
  int tries;
  entry.dwSize = sizeof entry;
  if (snap == INVALID_HANDLE_VALUE) return 0;
  if (Thread32First(snap, &entry)) {
    do {
      if (entry.th32OwnerProcessID == GetCurrentProcessId() &&
          starts_in(entry.th32ThreadID, module))
        thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, entry.th32ThreadID);
    } while (!thread && Thread32Next(snap, &entry));
  }
  CloseHandle(snap);
  for (tries = 0; thread && tries < 100; tries++) {
    if (!QueryThreadCycleTime(thread, &now)) break;
    if (now != 0 && now == before) {
      CloseHandle(thread);
      return 1;
    }
    before = now;
    Sleep(100);
  }
  if (thread) CloseHandle(thread);
  return 0;
}

static FARPROC need(HMODULE dll, const char *name) {
  FARPROC p = GetProcAddress(dll, name);
  if (!p) {
    printf("no export %s\n", name);
    exit(2);
  }
  return p;
}

static HMODULE load(const wchar_t *path) {
  HMODULE dll = LoadLibraryW(path);
  if (!dll) {
    printf("LoadLibrary: %lu\n", GetLastError());
    exit(2);
  }
  return dll;
}

static void start(HMODULE dll, const wchar_t *dir) {
  if (((StartFn)need(dll, "wp_start_early"))(dir) != 1) {
    printf("early start failed\n");
    exit(2);
  }
}

#define IS(name) (wcscmp(what, L##name) == 0)

int wmain(int argc, wchar_t **argv) {
  const wchar_t *path, *dir, *what;
  HMODULE dll;
  HANDLE thread = NULL;
  if (argc != 4) return 2;
  path = argv[1];
  dir = argv[2];
  what = argv[3];
  SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
  _set_abort_behavior(0, _WRITE_ABORT_MSG);
  setvbuf(stdout, NULL, _IONBF, 0);

  /* A host that loads and unloads the library around each request. */
  if (IS("requests_pinned") || IS("requests_unpinned")) {
    int request;
    for (request = 1; request <= 3; request++) {
      dll = load(path);
      if (IS("requests_pinned") && ((IntFn)need(dll, "wp_pin"))() == 0) return 2;
      printf("count=%d ", ((IntFn)need(dll, "wp_count"))());
      FreeLibrary(dll);
      printf("loaded_after_free=%d\n", GetModuleHandleW(path) != NULL);
    }
    return 0;
  }

  /* Stop and unload before the SDK's thread has run at all. A new thread does
     not start while the loader lock is held, so holding it over the start, the
     stop and the unload makes that order certain instead of rare. */
  if (IS("unstarted_free")) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    LockLoaderFn lock = (LockLoaderFn)GetProcAddress(ntdll, "LdrLockLoaderLock");
    UnlockLoaderFn unlock =
        (UnlockLoaderFn)GetProcAddress(ntdll, "LdrUnlockLoaderLock");
    ULONG_PTR cookie = 0;
    dll = load(path);
    if (!lock || !unlock || lock(0, NULL, &cookie) < 0) return 2;
    printf("locked ");
    start(dll, dir);
    printf("started ");
    ((VoidFn)need(dll, "wp_stop"))();
    printf("stopped ");
    remember_image(dll);
    AddVectoredExceptionHandler(0, report_fault);
    FreeLibrary(dll);
    printf("loaded_after_free=%d\n", GetModuleHandleW(path) != NULL);
    unlock(0, cookie);
    Sleep(2000);
    printf("returning\n");
    return 0;
  }

  /* A thread that is running before the library is even loaded, as an
     interpreter's threads are. */
  if (IS("thread_fault")) {
    HANDLE running = CreateEventW(NULL, TRUE, FALSE, NULL);
    go = CreateEventW(NULL, TRUE, FALSE, NULL);
    thread = CreateThread(NULL, 0, waiting_thread, running, 0, NULL);
    if (WaitForSingleObject(running, 10000) != WAIT_OBJECT_0) return 2;
  }
  dll = load(path);
  if (IS("threads")) printf("before=%d ", threads(dll));
  start(dll, dir);

  if (IS("threads")) {
    printf("early=%d ", threads(dll));
    start(dll, dir);
    printf("again=%d ", threads(dll));
    ((VoidFn)need(dll, "wp_stop"))();
    Sleep(200);
    printf("stopped=%d\n", threads(dll));
    return 0;
  }
  if (IS("clean")) {
    ((VoidFn)need(dll, "wp_stop"))();
    return 0;
  }
  /* What an embedder does on its way out: stop, then unload. */
  if (IS("stopped_free_exit") || IS("stopped_free_fault")) {
    ((VoidFn)need(dll, "wp_stop"))();
    /* The SDK's thread has to have reached its wait inside the DLL: see
       "unstarted_free" for one that has not. */
    if (!parked(dll)) {
      printf("the SDK's thread did not come to a wait\n");
      return 2;
    }
    remember_image(dll);
    AddVectoredExceptionHandler(0, report_fault);
    FreeLibrary(dll);
    printf("loaded_after_free=%d\n", GetModuleHandleW(path) != NULL);
    Sleep(200);
    if (IS("stopped_free_fault")) fault();
    printf("returning\n");
    return 0;
  }
  if (IS("armed_free_pinned") || IS("armed_free_unpinned")) {
    if (IS("armed_free_pinned") && ((IntFn)need(dll, "wp_pin"))() == 0) return 2;
    FreeLibrary(dll);
    printf("loaded_after_free=%d\n", GetModuleHandleW(path) != NULL);
    fault();
  }
  if (IS("fault")) fault();
  if (IS("thread_fault")) {
    SetEvent(go);
    WaitForSingleObject(thread, INFINITE);
  }
  if (IS("replaced_filter")) {
    SetUnhandledExceptionFilter(NULL);
    fault();
  }
  if (IS("stack_overflow")) printf("%d\n", recurse(0));
  if (IS("heap_corruption")) {
    HANDLE heap = GetProcessHeap();
    void *p = HeapAlloc(heap, 0, 64);
    HeapFree(heap, 0, p);
    HeapFree(heap, 0, p);
  }
  if (IS("abort")) abort();
  if (IS("raise")) raise(SIGABRT);
  if (IS("invalid_parameter")) _close(-1);
  if (IS("purecall")) _purecall();
  printf("the case did not end the process\n");
  return 99; /* not a status any case expects */
}
