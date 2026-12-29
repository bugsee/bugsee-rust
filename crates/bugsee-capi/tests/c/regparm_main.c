#include <stdio.h>

int regparm_probe(void);

int main(void) {
  int ok = regparm_probe();
  printf("regparm probe: %s\n", ok ? "ok" : "failed");
  return ok ? 0 : 1;
}
