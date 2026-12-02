#include "ext.h"

#include <openssl/asn1t.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <sys/socket.h>

#include "asn1/asn1c/ASIdentifiers.h"
#include "asn1/asn1c/IPAddressFamily.h"
#include "asn1/asn1c/OBJECT_IDENTIFIER.h"
#include "hash.h"
#include "json_util.h"
#include "libcrypto_util.h"
#include "log.h"
#include "nid.h"

static json_t *
unimplemented(void const *arg)
{
	return arg ? json_str_new("<Not implemented for now>") : json_null();
}

static json_t *
bc2json(void const *ext)
{
	BASIC_CONSTRAINTS const *bc = ext;
	json_t *parent;
	json_t *child;

	parent = json_obj_new();
	if (parent == NULL)
		return NULL;

	child = json_boolean(bc->ca);
	if (json_object_add(parent, "cA", child))
		goto fail;
	child = asn1int2json(bc->pathlen);
	if (json_object_add(parent, "pathLenConstraint", child))
		goto fail;

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static void
bc_destroy(void *bc)
{
	BASIC_CONSTRAINTS_free(bc);
}

static const struct extension_metadata BC = {
	"Basic Constraints",
	NID_basic_constraints,
	true,
	bc2json,
	bc_destroy,
};

static json_t *
ski2json(void const *ext)
{
	return asn1str2json(ext);
}

static void
ski_destroy(void *ski)
{
	ASN1_OCTET_STRING_free(ski);
}

static const struct extension_metadata SKI = {
	"Subject Key Identifier",
	NID_subject_key_identifier,
	false,
	ski2json,
	ski_destroy,
};

static json_t *
aki2json(void const *ext)
{
	AUTHORITY_KEYID const *aki = ext;
	json_t *parent;
	json_t *child;

	parent = json_obj_new();
	if (parent == NULL)
		return NULL;

	child = asn1str2json(aki->keyid);
	if (json_object_add(parent, "keyIdentifier", child))
		goto fail;
	child = unimplemented(aki->issuer);
	if (json_object_add(parent, "authorityCertIssuer", child))
		goto fail;
	child = asn1int2json(aki->serial);
	if (json_object_add(parent, "authorityCertSerialNumber", child))
		goto fail;

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static void
aki_destroy(void *aki)
{
	AUTHORITY_KEYID_free(aki);
}

static const struct extension_metadata AKI = {
	"Authority Key Identifier",
	NID_authority_key_identifier,
	false,
	aki2json,
	aki_destroy,
};

static json_t *
ku2json(void const *ext)
{
	ASN1_BIT_STRING const *ku = ext;
	ASN1STR_LEN_DATA_TYPE ku_len;
	json_t *parent;
	json_t *child;

	ku_len = ASN1STR_LEN(ku);
	if (ku_len != 1 && ku_len != 2)
		return NULL;

	parent = json_obj_new();
	if (parent == NULL)
		return NULL;

	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 0));
	if (json_object_add(parent, "digitalSignature", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 1));
	if (json_object_add(parent, "contentCommitment", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 2));
	if (json_object_add(parent, "keyEncipherment", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 3));
	if (json_object_add(parent, "dataEncipherment", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 4));
	if (json_object_add(parent, "keyAgreement", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 5));
	if (json_object_add(parent, "keyCertSign", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 6));
	if (json_object_add(parent, "cRLSign", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 7));
	if (json_object_add(parent, "encipherOnly", child))
		goto fail;
	child = json_boolean(ASN1_BIT_STRING_get_bit(ku, 8));
	if (json_object_add(parent, "decipherOnly", child))
		goto fail;

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static void
ku_destroy(void *ku)
{
	ASN1_BIT_STRING_free(ku);
}

static const struct extension_metadata KU = {
	"Key Usage",
	NID_key_usage,
	true,
	ku2json,
	ku_destroy,
};

static json_t *
rdn2json(STACK_OF(X509_NAME_ENTRY) *rdn)
{
	json_t *root;
	json_t *parent;
	json_t *child;
	X509_NAME_ENTRY *name;
	int n;

	root = json_array_new();
	if (root == NULL)
		return NULL;

	for (n = 0; n < sk_X509_NAME_ENTRY_num(rdn); n++) {
		name = sk_X509_NAME_ENTRY_value(rdn, n);

		if (json_array_add(root, parent = json_obj_new()))
			goto fail;

		child = oid2json(X509_NAME_ENTRY_get_object(name));
		if (json_object_add(parent, "type", child))
			goto fail;
		child = asn1str2json(X509_NAME_ENTRY_get_data(name));
		if (json_object_add(parent, "value", child))
			goto fail;
	}

	return root;

fail:	json_decref(root);
	return NULL;
}

static json_t *
dpname2json(DIST_POINT_NAME const *dpn)
{
	if (dpn == NULL)
		return json_null();
	return (dpn->type)
	    ? rdn2json(dpn->name.relativename)
	    : gns2json(dpn->name.fullname);
}

static json_t *
cdp2json(void const *ext)
{
	STACK_OF(DIST_POINT) const *crldp = ext;
	json_t *root;
	json_t *parent;
	json_t *child;
	DIST_POINT *dp;
	int d;

	root = json_array_new();
	if (root == NULL)
		return NULL;

	for (d = 0; d < sk_DIST_POINT_num(crldp); d++) {
		dp = sk_DIST_POINT_value(crldp, d);

		if (json_array_add(root, parent = json_obj_new()))
			goto fail;

		child = dpname2json(dp->distpoint);
		if (json_object_add(parent, "distributionPoint", child))
			goto fail;
		child = unimplemented(dp->reasons);
		if (json_object_add(parent, "reasons", child))
			goto fail;
		child = gns2json(dp->CRLissuer);
		if (json_object_add(parent, "cRLIssuer", child))
			goto fail;
	}

	return root;

fail:	json_decref(root);
	return NULL;
}

static void
cdp_destroy(void *crldp)
{
	sk_DIST_POINT_pop_free(crldp, DIST_POINT_free);
}

static const struct extension_metadata CDP = {
	"CRL Distribution Points",
	NID_crl_distribution_points,
	false,
	cdp2json,
	cdp_destroy,
};

static json_t *
aia2json(void const *ext)
{
	AUTHORITY_INFO_ACCESS const *ia = ext;
	ACCESS_DESCRIPTION *ad;
	json_t *root;
	json_t *parent;
	json_t *child;
	int i;

	root = json_array_new();
	if (root == NULL)
		return NULL;

	for (i = 0; i < sk_ACCESS_DESCRIPTION_num(ia); i++) {
		ad = sk_ACCESS_DESCRIPTION_value(ia, i);

		if (json_array_add(root, parent = json_obj_new()))
			goto fail;

		child = oid2json(ad->method);
		if (json_object_add(parent, "accessMethod", child))
			goto fail;
		child = gn2json(ad->location);
		if (json_object_add(parent, "accessLocation", child))
			goto fail;
	}

	return root;

fail:	json_decref(root);
	return NULL;
}

static void
aia_destroy(void *aia)
{
	AUTHORITY_INFO_ACCESS_free(aia);
}

static const struct extension_metadata AIA = {
	"Authority Information Access",
	NID_info_access,
	false,
	aia2json,
	aia_destroy,
};

static const struct extension_metadata SIA = {
	"Subject Information Access",
	NID_sinfo_access ,
	false,
	aia2json,
	aia_destroy,
};

static json_t *
pq2json(POLICYQUALINFO const *pqi)
{
	json_t *parent;
	json_t *child;

	if (pqi == NULL)
		return json_null();

	parent = json_obj_new();
	if (parent == NULL)
		return NULL;

	child = oid2json(pqi->pqualid);
	if (json_object_add(parent, "policyQualifierId", child))
		goto fail;
	child = unimplemented(&pqi->d);
	if (json_object_add(parent, "qualifier", child))
		goto fail;

	return NULL;

fail:	json_decref(parent);
	return NULL;
}

static json_t *
pqs2json(STACK_OF(POLICYQUALINFO) const *pqs)
{
	json_t *parent;
	json_t *child;
	int i;

	if (pqs == NULL)
		return json_null();

	parent = json_array_new();
	if (parent == NULL)
		return NULL;

	for (i = 0; i < sk_POLICYQUALINFO_num(pqs); i++) {
		child = pq2json(sk_POLICYQUALINFO_value(pqs, i));
		if (json_array_add(parent, child))
			goto fail;
	}

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static json_t *
pi2json(POLICYINFO const *pi)
{
	json_t *parent;
	json_t *child;

	if (pi == NULL)
		return json_null();

	parent = json_obj_new();
	if (parent == NULL)
		return NULL;

	child = oid2json(pi->policyid);
	if (json_object_add(parent, "policyIdentifier", child))
		goto fail;
	child = pqs2json(pi->qualifiers);
	if (json_object_add(parent, "policyQualifiers", child))
		goto fail;

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static json_t *
cp2json(void const *ext)
{
	CERTIFICATEPOLICIES const *cp = ext;
	json_t *parent;
	json_t *child;
	int i;

	parent = json_array_new();
	if (parent == NULL)
		return NULL;

	for (i = 0; i < sk_POLICYINFO_num(cp); i++) {
		child = pi2json(sk_POLICYINFO_value(cp, i));
		if (json_array_add(parent, child))
			goto fail;
	}

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static void
cp_destroy(void *cp)
{
	CERTIFICATEPOLICIES_free(cp);
}

static const struct extension_metadata CP = {
	"Certificate Policies",
	NID_certificate_policies,
	true,
	cp2json,
	cp_destroy,
};

static json_t *
p2json(ASN1_BIT_STRING const *ap, int af)
{
	size_t ap_len;
	int ap_unused_bits;
	unsigned char bin[16];
	char str[INET6_ADDRSTRLEN];
	unsigned int length;
	char full[INET6_ADDRSTRLEN + 4];
	int written;

	if (ap == NULL)
		return json_null();

	/* ASN1_BIT_STRING_get_length() thinks length zero is an error... */
	if (ASN1STR_LEN(ap) == 0) {
		str[0] = 0;
		length = 0;
		goto end;
	}

#if OPENSSL_VERSION_MAJOR >= 4
	if (ASN1_BIT_STRING_get_length(ap, &ap_len, &ap_unused_bits) != 1)
		return json_null();
#else
	ap_len = ap->length;
	ap_unused_bits = (ap->flags & ASN1_STRING_FLAG_BITS_LEFT)
	    ? (ap->flags & 0x07)
	    : 0;
#endif
	if (ap_len > 16)
		return json_null();

	memset(bin, 0, sizeof(bin));
	memcpy(bin, ASN1_STRING_get0_data(ap), ap_len);
	if (inet_ntop(af, bin, str, INET6_ADDRSTRLEN) == NULL)
		return NULL;

	length = 8 * ap_len - ap_unused_bits;

end:	written = snprintf(full, INET6_ADDRSTRLEN + 4, "%s/%u", str, length);
	return json_strn_new(full, written);
}

static json_t *
iaor2json(IPAddressOrRange const *iaor, int af)
{
	if (iaor == NULL)
		return json_null();

	switch (iaor->type) {
	case IPAddressOrRange_addressPrefix:
		return p2json(iaor->u.addressPrefix, af);
	case IPAddressOrRange_addressRange:
		return unimplemented(iaor->u.addressRange);
	}

	return NULL;
}

static json_t *
iaors2json(IPAddressOrRanges *iaor, int af)
{
	json_t *parent;
	json_t *child;
	int i;

	if (iaor == NULL)
		return json_null();

	parent = json_array_new();
	if (parent == NULL)
		return NULL;

	for (i = 0; i < sk_IPAddressOrRange_num(iaor); i++) {
		child = iaor2json(sk_IPAddressOrRange_value(iaor, i), af);
		if (json_array_add(parent, child))
			goto fail;
	}

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static json_t *
iac2json(IPAddressChoice const *iac, int af)
{
	if (iac == NULL)
		return json_null();

	switch (iac->type) {
	case IPAddressChoice_inherit:
		return json_str_new("inherit");
	case IPAddressChoice_addressesOrRanges:
		return iaors2json(iac->u.addressesOrRanges, af);
	}

	return NULL;
}

static json_t *
iaf2json(IPAddressFamily const *iaf)
{
	json_t *parent;
	json_t *child;
	unsigned char const *af_data;
	ASN1STR_LEN_DATA_TYPE af_len;
	char const *family;
	int afid;

	if (iaf == NULL)
		return json_null();

	parent = json_obj_new();
	if (parent == NULL)
		return NULL;

	af_data = ASN1_STRING_get0_data(iaf->addressFamily);
	af_len = ASN1STR_LEN(iaf->addressFamily);

	if (af_len != 2)
		goto fail;

	if (af_data[0] == 0 && af_data[1] == 1) {
		family = "IPv4";
		afid = AF_INET;
	} else if (af_data[0] == 0 && af_data[1] == 2) {
		family = "IPv6";
		afid = AF_INET6;
	} else {
		goto fail;
	}

	child = json_str_new(family);
	if (json_object_add(parent, "addressFamily", child))
		goto fail;
	child = iac2json(iaf->ipAddressChoice, afid);
	if (json_object_add(parent, "ipAddressChoice", child))
		goto fail;

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static json_t *
ir2json(void const *ext)
{
	STACK_OF(IPAddressFamily) const *iafs = ext;
	json_t *parent;
	json_t *child;
	int i;

	parent = json_array_new();
	if (parent == NULL)
		return NULL;

	for (i = 0; i < sk_IPAddressFamily_num(iafs); i++) {
		child = iaf2json(sk_IPAddressFamily_value(iafs, i));
		if (json_array_add(parent, child))
			goto fail;
	}

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static void
ir_destroy(void *ir)
{
	sk_IPAddressFamily_pop_free(ir, IPAddressFamily_free);
}

static const struct extension_metadata IR = {
	"IP Resources",
	NID_sbgp_ipAddrBlock,
	true,
	ir2json,
	ir_destroy,
};

static json_t *
asr2json(ASRange const *range)
{
	json_t *root;

	if (range == NULL)
		return json_null();

	root = json_obj_new();
	if (root == NULL)
		return NULL;
	if (json_object_add(root, "min", asn1int2json(range->min)))
		goto fail;
	if (json_object_add(root, "max", asn1int2json(range->max)))
		goto fail;

	return root;

fail:	json_decref(root);
	return NULL;
}

static json_t *
aor2json(ASIdOrRange const *aor)
{
	if (aor == NULL)
		return json_null();

	switch (aor->type) {
	case ASIdOrRange_id:
		return asn1int2json(aor->u.id);
	case ASIdOrRange_range:
		return asr2json(aor->u.range);
	}

	return NULL;
}

static json_t *
aior2json(ASIdOrRanges *aior)
{
	json_t *parent;
	json_t *child;
	int i;

	if (aior == NULL)
		return json_null();

	parent = json_array_new();
	if (parent == NULL)
		return NULL;

	for (i = 0; i < sk_ASIdOrRange_num(aior); i++) {
		child = aor2json(sk_ASIdOrRange_value(aior, i));
		if (json_array_add(parent, child))
			goto fail;
	}
	return parent;

fail:	json_decref(parent);
	return NULL;
}

static json_t *
asidc2json(ASIdentifierChoice const *asidc)
{
	if (asidc == NULL)
		return json_null();

	switch (asidc->type) {
	case ASIdentifierChoice_inherit:
		return json_str_new("inherit");
	case ASIdentifierChoice_asIdsOrRanges:
		return aior2json(asidc->u.asIdsOrRanges);
	}

	return NULL;
}

static json_t *
ar2json(void const *ext)
{
	ASIdentifiers const *asid = ext;
	json_t *root;

	if (asid == NULL)
		return json_null();

	root = json_obj_new();
	if (root == NULL)
		return NULL;
	if (json_object_add(root, "asnum", asidc2json(asid->asnum)))
		goto fail;
	if (json_object_add(root, "rdi", asidc2json(asid->rdi)))
		goto fail;

	return root;

fail:	json_decref(root);
	return NULL;
}

static void
ar_destroy(void *ar)
{
	ASIdentifiers_free(ar);
}

static const struct extension_metadata AR = {
	"AS Resources",
	NID_sbgp_autonomousSysNum,
	true,
	ar2json,
	ar_destroy,
};

static struct extension_metadata IR2 = {
	"Amended IP Resources",
	-1,
	true,
	ir2json,
	ir_destroy,
};

static struct extension_metadata AR2 = {
	"Amended AS Resources",
	-1,
	true,
	ar2json,
	ir_destroy,
};

static json_t *
cn2json(void const *ext)
{
	return asn1int2json(ext);
}

static void
cn_destroy(void *cn)
{
	ASN1_INTEGER_free(cn);
}

static const struct extension_metadata CN = {
	"CRL Number",
	NID_crl_number,
	false,
	cn2json,
	cn_destroy,
};

static json_t *
eku2json(void const *ext)
{
	EXTENDED_KEY_USAGE const *eku = ext;
	json_t *parent;
	json_t *child;
	int i;

	parent = json_array_new();
	if (parent == NULL)
		return parent;

	for (i = 0; i < sk_ASN1_OBJECT_num(eku); i++) {
		child = oid2json(sk_ASN1_OBJECT_value(eku, i));
		if (json_array_add(parent, child))
			goto fail;
	}

	return parent;

fail:	json_decref(parent);
	return NULL;
}

static void
eku_destroy(void *eku)
{
	EXTENDED_KEY_USAGE_free(eku);
}

static const struct extension_metadata EKU = {
	"Extended Key Usage",
	NID_ext_key_usage,
	false,
	eku2json,
	eku_destroy,
};

int extension_init(void)
{
	IR2.nid = nid_ipAddrBlocksv2();
	AR2.nid = nid_autonomousSysIdsv2();
	return 0;
}

struct extension_metadata const *ext_bc(void)	{ return &BC; }
struct extension_metadata const *ext_ski(void)	{ return &SKI; }
struct extension_metadata const *ext_aki(void)	{ return &AKI; }
struct extension_metadata const *ext_ku(void)	{ return &KU; }
struct extension_metadata const *ext_cdp(void)	{ return &CDP; }
struct extension_metadata const *ext_aia(void)	{ return &AIA; }
struct extension_metadata const *ext_sia(void)	{ return &SIA; }
struct extension_metadata const *ext_cp(void)	{ return &CP; }
struct extension_metadata const *ext_ir(void)	{ return &IR; }
struct extension_metadata const *ext_ar(void)	{ return &AR; }
struct extension_metadata const *ext_ir2(void)	{ return &IR2; }
struct extension_metadata const *ext_ar2(void)	{ return &AR2; }
struct extension_metadata const *ext_cn(void)	{ return &CN; }
struct extension_metadata const *ext_eku(void)	{ return &EKU; }

struct extension_metadata const **
ext_metadatas(void)
{
	static struct extension_metadata const *array[] = {
		&BC,  &SKI, &AKI, &KU,
		&CDP, &AIA, &SIA, &CP,
		&IR,  &AR,  &IR2, &AR2,
		&CN,  &EKU, NULL
	};
	return array;
}

static char *
ext_oid(X509_EXTENSION *ext, char *buf)
{
	ASN1_OBJECT const *oid = X509_EXTENSION_get_object(ext);
	return (OBJ_obj2txt(buf, OID_STR_MAXLEN, oid, 1) > 0) ? buf : NULL;
}

static int
handle_extension(struct extension_handler *handlers, X509_EXTENSION *ext)
{
	int nid;
	struct extension_handler *handler;
	void *decoded;
	char oid[OID_STR_MAXLEN];
	int error;

	nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));

	for (handler = handlers; handler->meta != NULL; handler++) {
		if (handler->meta->nid == nid) {
			if (handler->found)
				goto dupe;
			handler->found = true;

			if (handler->meta->critical) {
				if (!X509_EXTENSION_get_critical(ext))
					goto not_critical;
			} else {
				if (X509_EXTENSION_get_critical(ext))
					goto critical;
			}

			if (handler->cb == NULL)
				return 0; /* Nothing to validate, for now. */

			decoded = X509V3_EXT_d2i(ext);
			if (decoded == NULL)
				return cannot_decode(handler->meta);

			error = handler->cb(decoded, handler->arg);

			handler->meta->destructor(decoded);
			return error;
		}
	}

	if (!X509_EXTENSION_get_critical(ext)) {
		if (pr_trc_enabled())
			pr_trc("Ignoring unknown non-critical extension: %s",
			    ext_oid(ext, oid));
		return 0;
	}

	return pr_err("Certificate has unknown critical extension: %s",
	    ext_oid(ext, oid));
dupe:
	return pr_err("Certificate has more than one '%s' extension.",
	    handler->meta->name);
not_critical:
	return pr_err("Extension '%s' is supposed to be marked critical.",
	    handler->meta->name);
critical:
	return pr_err("Extension '%s' is not supposed to be marked critical.",
	    handler->meta->name);
}

int
handle_extensions(struct extension_handler *handlers,
    STACK_OF(X509_EXTENSION) const *extensions)
{
	struct extension_handler *handler;
	int e;
	int error;

	for (e = 0; e < sk_X509_EXTENSION_num(extensions); e++) {
		error = handle_extension(handlers,
		    sk_X509_EXTENSION_value(extensions, e));
		if (error)
			return error;
	}

	for (handler = handlers; handler->meta != NULL; handler++) {
		if (handler->mandatory && !handler->found)
			return pr_err("Certificate is missing the '%s' extension.",
			    handler->meta->name);
	}

	return 0;
}

int
cannot_decode(struct extension_metadata const *meta)
{
	return pr_err("Extension '%s' seems to be malformed. Cannot decode.",
	    meta->name);
}

/**
 * Returns 0 if the identifier (ie. SHA-1 hash) of @cert's public key is @hash.
 * Otherwise returns error code.
 */
int
validate_public_key_hash(X509 *cert, ASN1_OCTET_STRING *hash,
    char const *hash_name)
{
	X509_PUBKEY OPENSSL4_CONST *pubkey;
	const unsigned char *spk;
	int spk_len;
	unsigned char const *hash_data;
	ASN1STR_LEN_DATA_TYPE hash_len;
	int ok;
	int error;

	/*
	 * I really can't tell if this validation needs to be performed.
	 * Probably not.
	 *
	 * "Applications are not required to verify that key identifiers match
	 * when performing certification path validation."
	 * (rfc5280#section-4.2.1.2)
	 *
	 * From its context, my reading is that the quote refers to the
	 * "parent's SKI must equal the children's AKI" requirement, not the
	 * "child's SKI must equal the SHA-1 of its own's SPK" requirement. So
	 * I think that we're only supposed to check the SHA-1. Or nothing at
	 * all, because we only care about the keys, not their identifiers.
	 *
	 * But the two requirements actually have a lot in common:
	 *
	 * The quote is from 5280, not 6487. 6487 chooses to enforce the SKI's
	 * "SHA-1 as identifier" option, even for the AKI. And if I'm validating
	 * the AKI's SHA-1, then I'm also indirectly checking the children vs
	 * parent relationship.
	 *
	 * Bottom line, I don't know. But better be safe than sorry, so here's
	 * the validation.
	 */

	/* Get the SPK (ask libcrypto) */
	pubkey = X509_get_X509_PUBKEY(cert);
	if (pubkey == NULL)
		return pr_crypto_err("X509_get_X509_PUBKEY() returned NULL");

	ok = X509_PUBKEY_get0_param(NULL, &spk, &spk_len, NULL, pubkey);
	if (!ok)
		return pr_crypto_err("X509_PUBKEY_get0_param() returned %d", ok);

	hash_data = ASN1_STRING_get0_data(hash);
	hash_len = ASN1STR_LEN(hash);

#if OPENSSL_VERSION_NUMBER < 0x40100000L
	if (hash_len < 0 || SIZE_MAX < hash_len) {
		return pr_err("%s length (%d) is out of bounds. (0-%zu)",
		    ext_ski()->name, hash_len, SIZE_MAX);
	}
#endif
	/*
	 * 16384 is extremely arbitrary. This if is more intended to sanitize
	 * the annoying libcrypto-induced int-to-size_t conversion than to
	 * prevent us from iterating too much.
	 *
	 * But for completeness sake: RSA PKCS #1 v1.5 with SHA-256 (ie. the
	 * algorithm specified by RFC 7935) is seemingly effectively required to
	 * length 270 bytes: 256 modulus + 3 exponent + relevant DER assembly.
	 *
	 * I went with a much higher limit to shield this from blowing up if
	 * they change the algorithm in the future. The actual public key
	 * validation lies elsewhere.
	 */
	if (spk_len < 0 || 16384 < spk_len) {
		return pr_err("The Subject Public Key length (%d) is out of bounds. (0-%d)",
		    spk_len, 16384);
	}

	/* Compare SPK hash with the SKI */
	error = hash_validate(hash_get_sha1(), spk, spk_len, hash_data, hash_len);
	if (error > 0) {
		pr_err("The Subject Public Key's hash does not match the %s.",
		    hash_name);
	}

	return abs(error);
}

int
handle_aki(void *ext, void *arg)
{
	AUTHORITY_KEYID *aki = ext;
	X509 *parent = arg;

	if (aki->keyid == NULL) {
		return pr_err("The %s lacks a keyIdentifier.",
		    ext_aki()->name);
	}
	if (aki->issuer != NULL) {
		return pr_err("The %s contains an authorityCertIssuer.",
		    ext_aki()->name);
	}
	if (aki->serial != NULL) {
		return pr_err("The %s contains an authorityCertSerialNumber.",
		    ext_aki()->name);
	}

	return validate_public_key_hash(parent, aki->keyid, "AKI");
}
