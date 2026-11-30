#ifndef SRC_RTR_DB_VPT_H_
#define SRC_RTR_DB_VPT_H_

#include <sys/queue.h>
#include "types/address.h"
#include "types/aspa.h"
#include "types/router_key.h"
#include "types/serial.h"
#include "types/uthash.h"
#include "types/vrp.h"

struct vp_table;

struct hashable_vrp {
	struct vrp data;
	// XXX union
	STAILQ_ENTRY(hashable_vrp) lh;
	UT_hash_handle hh;
};

struct hashable_key {
	struct router_key data;
	UT_hash_handle hh;
};

/* "Validated ASPA Payload" */
struct hashable_vap {
	struct aspa *v;
	UT_hash_handle hh;
};

struct vp_table *vpt_create(void);
void vpt_destroy(struct vp_table *);

void vpt_add_vrp(struct vp_table *, struct hashable_vrp *);
void vpt_add_vap(struct vp_table *, struct aspa *);
int vpt_join(struct vp_table *, struct vp_table *);

unsigned int vpt_vrp_count(struct vp_table *);
unsigned int vpt_vrp4_count(struct vp_table *);
unsigned int vpt_vrp6_count(struct vp_table *);
unsigned int vpt_rk_count(struct vp_table *);
unsigned int vpt_aspa_count(struct vp_table *);
uint16_t vpt_session(struct vp_table *);
serial_t vpt_serial(struct vp_table *);

void vpt_sort(struct vp_table *);
int vpt_cache(struct vp_table *);

typedef int (*vrp_foreach_cb)(struct vrp const *, void *);
int vpt_foreach_vrp(struct vp_table const *, vrp_foreach_cb, void *);
void vpt_rm_vrp(struct vp_table *, struct vrp const *);

typedef int (*rk_foreach_cb)(struct router_key const *, void *);
int vpt_foreach_rk(struct vp_table const *, rk_foreach_cb, void *);
void vpt_rm_rk(struct vp_table *, struct router_key const *);

typedef int (*aspa_foreach_cb)(struct aspa const *, void *);
int vpt_foreach_aspa(struct vp_table const *, aspa_foreach_cb, void *);

STAILQ_HEAD(vrp_list, hashable_vrp);
void vrps_queue_v4(struct vrp_list *, uint32_t, struct ipv4_prefix *, uint8_t);
void vrps_queue_v6(struct vrp_list *, uint32_t, struct ipv6_prefix *, uint8_t);
void vrps_commit(struct vp_table *, struct vrp_list *);
void vrps_clear(struct vrp_list *);

int rtrhandler_handle_rk(struct vp_table *, unsigned char const *,
    uint32_t, unsigned char const *);

#endif /* SRC_RTR_DB_VPT_H_ */
