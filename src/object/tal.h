#ifndef SRC_OBJECT_TAL_H_
#define SRC_OBJECT_TAL_H_

#include <stdatomic.h>
#include <stddef.h>

#include "common.h"
#include "rtr/db/vpt.h"
#include "types/uri.h"
#include "types/vthread.h"

/* This is RFC 8630. */

struct tal_stats {
	atomic_uint vrps4;
	atomic_uint vrps6;
	atomic_uint rks;
	atomic_uint vaps;
};

struct tal {
	char *path;
	struct uris urls;
	unsigned char *spki; /* Decoded; not base64. */
	size_t spki_len;

	struct tal_stats stats;
};

validation_verdict tal_traverse(struct validation_thread *, struct tal *);

struct tals {
	struct tal *array;
	size_t count;
	size_t capacity;
};

struct tals tals_load(void);
void tals_cleanup(struct tals *);

#endif /* SRC_OBJECT_TAL_H_ */
