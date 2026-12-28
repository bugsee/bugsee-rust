/* A shared library that embeds the static object and calls one function of it.
   Its own export table must not name any bugsee_* symbol. */
#include "bugsee.h"

__attribute__((visibility("default"))) int embedder_abi(void) { return (int)bugsee_abi_version(); }
