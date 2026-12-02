#ifndef SRC_ASN1_DECODE_H_
#define SRC_ASN1_DECODE_H_

#include <stdbool.h>
#include "asn1/asn1c/ANY.h"

int asn1_decode(const void *, size_t, asn_TYPE_descriptor_t const *, void **,
    bool);
int asn1_decode_any(ANY_t *, asn_TYPE_descriptor_t const *, void **, bool);
int asn1_decode_octet_string(OCTET_STRING_t *, asn_TYPE_descriptor_t const *,
    void **, bool);
int asn1_decode_file(char const *, asn_TYPE_descriptor_t const *, void **);

#endif /* SRC_ASN1_DECODE_H_ */
