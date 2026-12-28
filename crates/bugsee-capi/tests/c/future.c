/* Stands in for a program built against a later minor of the library: it needs
   a symbol in a version node (BUGSEE_1.1) that the library under test does not
   have. Linked against a stand-in library that has the node, it must be refused
   at load by the real library, by the version's name. */
#include <stdio.h>

int bugsee_added_later(void);

int main(void) {
  printf("loaded: %d\n", bugsee_added_later());
  return 0;
}
