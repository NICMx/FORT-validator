#include "object/roa.h"

#include <errno.h>

#include "asn1/asn1c/RouteOriginAttestation.h"
#include "asn1/decode.h"
#include "log.h"
#include "object/certificate.h"
#include "object/signed_object.h"
#include "types/fnstack.h"

static int
decode_roa(struct signed_object *so, struct RouteOriginAttestation **result)
{
	return asn1_decode_octet_string(
		so->sdata->encapContentInfo.eContent,
		&asn_DEF_RouteOriginAttestation,
		(void **) result,
		true
	);
}

static int
collect_vrp_v4(struct resources *parent, unsigned long asn,
    struct ROAIPAddress *roa_addr, struct vrp_list *vrps)
{
	struct ipv4_prefix pfx;
	unsigned long maxlen;
	char buf[INET_ADDRSTRLEN];
	int error;

	error = prefix4_decode(&roa_addr->address, &pfx);
	if (error)
		return error;

	pr_clutter("address: %s/%u", addr2str4(&pfx.addr, buf), pfx.len);

	if (roa_addr->maxLength != NULL) {
		if (asn_INTEGER2ulong(roa_addr->maxLength, &maxlen) < 0) {
			error = errno;
			pr_err("Invalid maxLength: %s", strerror(error));
			return error;
		}
		pr_clutter("maxLength: %lu", maxlen);

		if (maxlen > 32) {
			return pr_err("maxLength (%lu) is out of bounds (0-32).",
			    maxlen);
		}

		if (pfx.len > maxlen) {
			return pr_err("Prefix length (%u) > maxLength (%lu)",
			    pfx.len, maxlen);
		}

	} else {
		maxlen = pfx.len;
	}

	if (!resources_contains_ipv4(parent, &pfx)) {
		return pr_err("ROA is not allowed to advertise %s/%u.",
		    addr2str4(&pfx.addr, buf), pfx.len);
	}

	vrps_queue_v4(vrps, asn, &pfx, maxlen);
	return 0;
}

static int
collect_vrp_v6(struct resources *parent, unsigned long asn,
    struct ROAIPAddress *roa_addr, struct vrp_list *vrps)
{
	struct ipv6_prefix pfx;
	unsigned long maxlen;
	char buf[INET6_ADDRSTRLEN];
	int error;

	error = prefix6_decode(&roa_addr->address, &pfx);
	if (error)
		return error;

	pr_clutter("address: %s/%u", addr2str6(&pfx.addr, buf), pfx.len);

	if (roa_addr->maxLength != NULL) {
		if (asn_INTEGER2ulong(roa_addr->maxLength, &maxlen) < 0) {
			error = errno;
			pr_err("Invalid maxLength: %s", strerror(error));
			return error;
		}
		pr_clutter("maxLength: %lu", maxlen);

		if (maxlen > 128) {
			return pr_err("maxLength (%lu) is out of bounds (0-128).",
			    maxlen);
		}

		if (pfx.len > maxlen) {
			return pr_err("Prefix length (%u) > maxLength (%lu)",
			    pfx.len, maxlen);
		}

	} else {
		maxlen = pfx.len;
	}

	if (!resources_contains_ipv6(parent, &pfx)) {
		return pr_err("ROA is not allowed to advertise %s/%u.",
		    addr2str6(&pfx.addr, buf), pfx.len);
	}

	vrps_queue_v6(vrps, asn, &pfx, maxlen);
	return 0;
}

static int
collect_vrp(struct resources *parent, unsigned long asn, uint8_t family,
    struct ROAIPAddress *roa_addr, struct vrp_list *vrps)
{
	switch (family) {
	case 1: /* IPv4 */
		return collect_vrp_v4(parent, asn, roa_addr, vrps);
	case 2: /* IPv6 */
		return collect_vrp_v6(parent, asn, roa_addr, vrps);
	}

	return pr_err("Unknown family value: %u", family);
}

static int
collect_vrps(struct RouteOriginAttestation *roa, struct resources *parent,
    struct vrp_list *vrps)
{
	struct ROAIPAddressFamily *block;
	unsigned long version;
	unsigned long asn;
	int b;
	int a;
	int error;

	if (roa->version != NULL) {
		error = asn_INTEGER2ulong(roa->version, &version);
		if (error) {
			if (errno) {
				pr_err("Error casting ROA's version: %s",
				    strerror(errno));
			}
			return pr_err("The ROA's version isn't a valid long");
		}
		/* rfc6482#section-3.1 */
		if (version != 0) {
			return pr_err("ROA's version (%lu) is nonzero.",
			    version);
		}
	}

	/* rfc6482#section-3.2 */
	if (asn_INTEGER2ulong(&roa->asId, &asn) != 0) {
		if (errno) {
			pr_err("Error casting ROA's AS ID value: %s",
			    strerror(errno));
		}
		return pr_err("ROA's AS ID couldn't be parsed as unsigned long");
	}

	if (asn > UINT32_MAX)
		return pr_err("AS value (%lu) is out of range.", asn);

	/* rfc6482#section-3.3 */

	if (roa->ipAddrBlocks.list.array == NULL)
		return pr_err("ipAddrBlocks array is NULL.");

	for (b = 0; b < roa->ipAddrBlocks.list.count; b++) {
		block = roa->ipAddrBlocks.list.array[b];
		if (block == NULL)
			return pr_err("Address block array element is NULL.");

		if (block->addressFamily.size != 2)
			goto family_error;
		if (block->addressFamily.buf[0] != 0)
			goto family_error;
		if (block->addressFamily.buf[1] != 1 &&
		    block->addressFamily.buf[1] != 2)
			goto family_error;

		if (block->addresses.list.array == NULL)
			return pr_err("ROA's address list array is NULL.");

		for (a = 0; a < block->addresses.list.count; a++) {
			error = collect_vrp(parent, asn,
			    block->addressFamily.buf[1],
			    block->addresses.list.array[a], vrps);
			if (error)
				return error;
		}
	}

	return 0;

family_error:
	return pr_err("ROA's IP family is not v4 or v6.");
}

int
roa_traverse(struct validation_thread *vt, struct cache_mapping const *map,
    struct rpki_certificate *parent)
{
	static OID oid = OID_ROA;
	struct oid_arcs arcs = OID2ARCS("roa", oid);
	struct signed_object so;
	struct rpki_certificate ee;
	struct RouteOriginAttestation *roa;
	struct vrp_list vrps;
	struct vrp_counters counters = { 0 };
	int error;

	/* Prepare */
	pr_trc("Checking ROA: %s", uri_str(&map->url));
	fnstack_push_map(map);

	/* Decode */
	so.type = SOT_ROA;
	error = signed_object_decode(&so, map);
	if (error)
		goto end1;
	error = decode_roa(&so, &roa);
	if (error)
		goto end2;

	/* Prepare validation arguments */
	cer_init_ee(&ee, parent, false);

	/* Validate and handle everything */
	error = signed_object_validate(&so, &ee, &arcs);
	if (error)
		goto end4;
	STAILQ_INIT(&vrps);
	error = collect_vrps(roa, ee.resources, &vrps);
	if (error)
		goto end5;

	vrps_commit(vt->tbl, &vrps, &counters);
	if (counters.v4 != 0)
		atomic_fetch_add(&ee.tal->stats.vrps4, counters.v4);
	if (counters.v6 != 0)
		atomic_fetch_add(&ee.tal->stats.vrps6, counters.v6);

end5:	vrps_clear(&vrps);
end4:	cer_cleanup(&ee);
	ASN_STRUCT_FREE(asn_DEF_RouteOriginAttestation, roa);
end2:	signed_object_cleanup(&so);
end1:	fnstack_pop();
	pr_trc("ROA done.");
	return error;
}
