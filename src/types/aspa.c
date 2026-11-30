#include "types/aspa.h"

#include <stdio.h>
#include <stdlib.h>

#include "types/array.h"

void
vap_refget(struct vap *vap)
{
	vap->refs++;
}

void
vap_refput(struct vap *vap)
{
	if ((vap->refs--) <= 1) {
		free(vap->providers.asids);
		free(vap);
	}
}

int
vap_print(struct vap const *vap, void *arg)
{
	array_index i;
	printf("- [ASPA customerASID:%u\n", vap->customer);
	for (i = 0; i < vap->providers.count; i++)
		printf("    [Provider:%u]\n", vap->providers.asids[i]);
	printf("  ]\n");
	return 0;
}

bool
providers_equal(struct aspa_providers *a, struct aspa_providers *b)
{
	array_index i;

	if (a == b)
		return true;
	if (!a || !b || (a->count != b->count))
		return false;

	for (i = 0; i < a->count; i++)
		if (a->asids[i] != b->asids[i])
			return false;

	return true;
}
