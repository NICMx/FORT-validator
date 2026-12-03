#include "asn1/decode.h"

#include <errno.h>

#include "alloc.h"
#include "asn1/asn1c/ber_decoder.h"
#include "file.h"
#include "log.h"

/* Decoded BER data */
struct ber_data {
	const unsigned char *src;
	size_t src_size;
	size_t consumed;
};

static int
validate(asn_TYPE_descriptor_t const *descriptor, void *result, bool log)
{
	char errmsg[256];
	size_t errlen;

	/* The lib's inbuilt validations. (Probably not much.) */
	/* TODO (fine) Find out what this is and either exploit or remove it */
	errlen = sizeof(errmsg);
	if (asn_check_constraints(descriptor, result, errmsg, &errlen) < 0) {
		if (log)
			pr_err("Error validating ASN.1 object: %s", errmsg);
		return EINVAL;
	}

	return 0;
}

int
asn1_decode(const void *buffer, size_t buffer_size,
    asn_TYPE_descriptor_t const *descriptor, void **result, bool log)
{
	asn_dec_rval_t rval;
	int error;

	*result = NULL;

	rval = ber_decode(descriptor, result, buffer, buffer_size);
	if (rval.code != RC_OK) {
		/* Must free partial object according to API contracts. */
		ASN_STRUCT_FREE(*descriptor, *result);
		/* We expect the data to be complete; RC_WMORE is an error. */
		if (log)
			pr_err("Error '%u' decoding ASN.1 object around byte %zu",
			    rval.code, rval.consumed);
		return EINVAL;
	}

	error = validate(descriptor, *result, log);
	if (error) {
		ASN_STRUCT_FREE(*descriptor, *result);
		return error;
	}

	return 0;
}

int
asn1_decode_any(ANY_t *any, asn_TYPE_descriptor_t const *descriptor,
    void **result, bool log)
{
	return (any != NULL)
	    ? asn1_decode(any->buf, any->size, descriptor, result, log)
	    : pr_err("ANY '%s' is NULL.", descriptor->name);
}

int
asn1_decode_octet_string(OCTET_STRING_t *string,
    asn_TYPE_descriptor_t const *descriptor, void **result, bool log)
{
	return (string != NULL)
	    ? asn1_decode(string->buf, string->size, descriptor, result, log)
	    : pr_err("Octet String '%s' is NULL.", descriptor->name);
}

int
asn1_decode_file(char const *filename, asn_TYPE_descriptor_t const *descriptor,
    void **result)
{
	FILE *file;
	unsigned char *buf;
	int error, ret;
	asn_dec_rval_t rval;

	*result = NULL;

	file = fopen(filename, "rb");
	if (file == NULL) {
		error = errno;
		pr_err("Could not open file for reading: %s", strerror(error));
		return error;
	}

	buf = pmalloc(FILE_READ_BUFFER_SIZE);

again:
	ret = fread(buf, 1, FILE_READ_BUFFER_SIZE, file);
	if (ret < 1) {
		if (ferror(file)) {
			error = errno;
			if (!error)
				error = EINVAL;
			pr_err("File read error: %s", strerror(error));
			goto midfail;
		}
		if (feof(file)) {
			error = pr_err("File ended prematurely");
			goto midfail;
		}
		error = pr_err("Reached supposedly dead code");
		goto midfail;
	}

	rval = ber_decode(descriptor, result, buf, ret);
	switch (rval.code) {
	case RC_OK:
		if (feof(file))
			break;
		if (fread(buf, 1, FILE_READ_BUFFER_SIZE, file) > 0) {
			error = pr_err("File has padding after the DER content");
			goto midfail;
		}
		if (ferror(file)) {
			error = errno;
			if (!error)
				error = EINVAL;
			pr_err("File read error: %s", strerror(error));
			goto midfail;
		}
		if (feof(file))
			break;
		error = pr_err("Reached supposedly dead code");
		goto midfail;
	case RC_WMORE:
		goto again;
	case RC_FAIL:
		error = pr_err("Error decoding DER around byte %zu",
		    rval.consumed);
		goto midfail;
	}

	free(buf);
	fclose(file);

	error = validate(descriptor, *result, true);
	if (error)
		goto latefail;

	return 0;

midfail:
	free(buf);
	fclose(file);
latefail:
	/* Must free partial object according to API contracts */
	ASN_STRUCT_FREE(*descriptor, *result);
	return error;
}
