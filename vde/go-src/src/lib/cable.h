#ifndef CABLE_H
#define CABLE_H

#include <stddef.h>
#include <stdint.h>

/* Returns 0 when the cable cannot be created */
uintptr_t cable_create(const char *name);

/* Plug a persistent tap of the current network namespace in the cable, which deletes it when it leaves.
 * `ns` is the path of the network namespace the interface is about to be moved to.
 * Returns the end of the cable the tap took (0 or 1), or -1 with the reason in `error`: the tap is then deleted. */
int cable_join(uintptr_t cable, const char *tap_name, const char *ns, char *error, size_t size);

void cable_leave(uintptr_t cable, int end);

void cable_delete(uintptr_t cable);

#endif
