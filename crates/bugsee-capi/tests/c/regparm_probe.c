/* Calling-convention probe for 32-bit x86: a host built with -mregparm=3 must
   still pass the arguments of every call into the library on the stack. This file
   is compiled with -mregparm=3; it makes no call but the library's (the C library
   was not built that way). regparm_main.c is built without the flag and calls it.
   With -DREGPARM_BROKEN the declarations come without the header's convention
   attribute, which must make the probe fail: the check can fail. */
#include <stddef.h>
#include <stdint.h>

#ifdef REGPARM_BROKEN
const char *bugsee_status_name(int32_t status);
int32_t bugsee_has_capability(int32_t capability);
size_t bugsee_last_error(char *buf, size_t cap);
#else
#  include "bugsee.h"
#endif

static int same(const char *a, const char *b) {
  while (*a && *a == *b) {
    a++;
    b++;
  }
  return *a == *b;
}

__attribute__((cdecl, regparm(0))) int regparm_probe(void) {
  char buf[4];
  buf[0] = 'x';
  return same(bugsee_status_name(-5), "UNSUPPORTED") && same(bugsee_status_name(-13), "INTERNAL") &&
         bugsee_has_capability(7) == 0 && bugsee_last_error(buf, 4) == 0 && buf[0] == '\0';
}
