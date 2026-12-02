#ifndef SRC_LIBCRYPTO_UTIL_H_
#define SRC_LIBCRYPTO_UTIL_H_

#include <jansson.h>
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/safestack.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_MAJOR >= 4
#define OPENSSL4_CONST const
#else
#define OPENSSL4_CONST
#endif

#if OPENSSL_VERSION_NUMBER >= 0x40100000L
#define ASN1STR_LEN ASN1_STRING_get_length
#define ASN1STR_LEN_DATA_TYPE size_t
#define ASN1STR_LEN_FORMATTER "zu"
#else
#define ASN1STR_LEN ASN1_STRING_length
#define ASN1STR_LEN_DATA_TYPE int
#define ASN1STR_LEN_FORMATTER "d"
#endif

char *asn1time2str(ASN1_TIME const *);

json_t *oid2json(ASN1_OBJECT const *);
json_t *asn1int2json(ASN1_INTEGER const *);
json_t *asn1str2json(ASN1_STRING const *); /* octet string, bit string, etc */
json_t *asn1time2json(ASN1_TIME const *);
json_t *name2json(X509_NAME const *);
json_t *gn2json(GENERAL_NAME *);
json_t *gns2json(GENERAL_NAMES const *);
json_t *pubkey2json(EVP_PKEY *); /* LibreSSL needs not const */
json_t *exts2json(const STACK_OF(X509_EXTENSION) *);

#endif /* SRC_LIBCRYPTO_UTIL_H_ */
