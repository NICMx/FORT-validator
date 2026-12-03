#include "hash.h"

#include <stdlib.h>

#include "alloc.h"
#include "file.h"
#include "log.h"
#include "types/array.h"

/*
 * EVP_sha256() and EVP_sha1() are now mildly deprecated ("present for
 * compatibility with OpenSSL before version 3.0").
 *
 * This is because they want to encourage explicit fetching, but also because
 * they want us to stop hardcoding the algorithms in the code.
 *
 * But we're RFC-bound to use these algorithms, so we only want the explicit
 * fetching part. (Which is done during hash_setup().)
 */
static struct hash_algorithm sha1;
static struct hash_algorithm sha256;

int
hash_setup(void)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	sha1.md = EVP_MD_fetch(NULL, "SHA1", NULL);
	if (sha1.md == NULL)
		return pr_err("This version of libcrypto does not seem to support SHA1.");
	sha1.size = EVP_MD_get_size(sha1.md);
	sha1.name = EVP_MD_get0_name(sha1.md);

	sha256.md = EVP_MD_fetch(NULL, "SHA256", NULL);
	if (sha256.md == NULL) {
		EVP_MD_free(sha1.md);
		return pr_err("This version of libcrypto does not seem to support SHA256.");
	}
	sha256.size = EVP_MD_get_size(sha256.md);
	sha256.name = EVP_MD_get0_name(sha256.md);

#else
	sha1.md = EVP_get_digestbyname("sha1");
	if (sha1.md == NULL)
		return pr_err("This version of libcrypto does not seem to support SHA1.");
	sha1.size = EVP_MD_size(sha1.md);
	sha1.name = EVP_MD_name(sha1.md);

	sha256.md = EVP_get_digestbyname("sha256");
	if (sha256.md == NULL)
		return pr_err("This version of libcrypto does not seem to support SHA256.");
	sha256.size = EVP_MD_size(sha256.md);
	sha256.name = EVP_MD_name(sha256.md);

#endif

	return 0;
}

void
hash_teardown(void)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	EVP_MD_free(sha256.md);
	EVP_MD_free(sha1.md);
#endif
}

struct hash_algorithm const *
hash_get_sha1(void)
{
	return &sha1;
}

struct hash_algorithm const *
hash_get_sha256(void)
{
	return &sha256;
}

int
hash_file(struct hash_algorithm const *algorithm, char const *filename,
    unsigned char *result, size_t *result_size)
{
	FILE *file;
	unsigned char *buffer;
	size_t consumed;
	EVP_MD_CTX *ctx;
	unsigned int hash_size;
	int error;

	file = fopen(filename, "rb");
	if (file == NULL) {
		error = errno;
		pr_err("Could not open '%s' for reading: %s",
		    filename, strerror(error));
		return error;
	}

	buffer = pmalloc(FILE_READ_BUFFER_SIZE);

	ctx = EVP_MD_CTX_new();
	if (ctx == NULL)
		enomem_panic();

	if (!EVP_DigestInit_ex(ctx, algorithm->md, NULL)) {
		error = pr_crypto_err("EVP_DigestInit_ex() failed");
		goto end;
	}

	do {
		consumed = fread(buffer, 1, FILE_READ_BUFFER_SIZE, file);
		if (ferror(file)) {
			error = errno;
			if (!error)
				error = EINVAL;
			pr_err("File read failure: %s", strerror(error));
			goto end;
		}

		if (!EVP_DigestUpdate(ctx, buffer, consumed)) {
			error = pr_crypto_err("EVP_DigestUpdate() failed");
			goto end;
		}

	} while (!feof(file));

	if (!EVP_DigestFinal_ex(ctx, result, &hash_size)) {
		error = pr_crypto_err("EVP_DigestFinal_ex() failed");
		goto end;
	}
	if (hash_size != algorithm->size) {
		error = pr_err("libcrypto returned a %s hash sized %u bytes.",
		    algorithm->name, hash_size);
	}

	if (result_size)
		*result_size = hash_size;
	error = 0;

end:
	EVP_MD_CTX_free(ctx);
	free(buffer);
	fclose(file);
	return error;
}

int
hash_validate_file(struct hash_algorithm const *algorithm, char const *path,
    unsigned char const *expected, size_t expected_len)
{
	unsigned char actual[EVP_MAX_MD_SIZE];
	size_t actual_len;
	int error;

	pr_clutter("Validating file hash: %s", path);

	if (expected_len != hash_get_size(algorithm))
		return pr_err("%s string has bogus size: %zu",
		    hash_get_name(algorithm), expected_len);

	error = hash_file(algorithm, path, actual, &actual_len);
	if (error)
		return error;

	if (expected_len != actual_len)
		goto fail;
	if (memcmp(expected, actual, expected_len) != 0)
		goto fail;

	return 0;

fail:
	error = pr_err("File '%s' does not match its expected hash.", path);
#ifdef UNIT_TESTING
	size_t i;
	printf("Expected: ");
	for (i = 0; i < expected_len; i++)
		printf("%02x", expected[i]);
	printf("\nActual:   ");
	for (i = 0; i < actual_len; i++)
		printf("%02x", actual[i]);
	printf("\n");
#endif
	return error;
}

int
hash_buffer(struct hash_algorithm const *algorithm,
    unsigned char const *content, size_t content_len,
    unsigned char *hash, size_t expected_hash_len)
{
	EVP_MD_CTX *ctx;
	unsigned int actual_len;

	if (algorithm->size != expected_hash_len)
		return pr_err("libcrypto %s length (%zu) is not %zu",
		    algorithm->name, algorithm->size, expected_hash_len);

	ctx = EVP_MD_CTX_new();
	if (ctx == NULL)
		enomem_panic();

	if (!EVP_DigestInit_ex(ctx, algorithm->md, NULL) ||
	    !EVP_DigestUpdate(ctx, content, content_len) ||
	    !EVP_DigestFinal_ex(ctx, hash, &actual_len)) {
		EVP_MD_CTX_free(ctx);
		return pr_crypto_err("Buffer hashing failed");
	}

	EVP_MD_CTX_free(ctx);

	if (actual_len != algorithm->size)
		pr_panic("libcrypto returned a %s hash sized %u bytes.",
		    algorithm->name, actual_len);

	return 0;
}

/* Positive if hash mismatch, negative if some other error. */
int
hash_validate(struct hash_algorithm const *algorithm, unsigned char const *data,
    size_t data_len, unsigned char const *expected, size_t expected_len)
{
	unsigned char actual[EVP_MAX_MD_SIZE];
	int error;

	error = hash_buffer(algorithm, data, data_len, actual, expected_len);
	if (error)
		return -error;

	if (memcmp(expected, actual, expected_len) != 0)
		return EINVAL;

	return 0;
}

char const *
hash_get_name(struct hash_algorithm const *algorithm)
{
	return algorithm->name;
}

size_t
hash_get_size(struct hash_algorithm const *algorithm)
{
	return algorithm->size;
}

static unsigned int
hexchar2uint(char chr)
{
	if ('0' <= chr && chr <= '9')
		return chr - '0';
	if ('a' <= chr && chr <= 'f')
		return chr - 'a' + 10;
	if ('A' <= chr && chr <= 'F')
		return chr - 'A' + 10;
	return 32;
}

int
str2hash(char const *hexstr, size_t hexstrlen, struct rrdp_hash *hash)
{
	unsigned int digit;
	size_t i;

	if (hexstrlen != 2 * RRDP_HASH_LEN)
		return EINVAL;

	for (i = 0; i < RRDP_HASH_LEN; i++) {
		digit = hexchar2uint(hexstr[2 * i]);
		if (digit > 15)
			return EINVAL;
		hash->bytes[i] = digit << 4;

		digit = hexchar2uint(hexstr[2 * i + 1]);
		if (digit > 15)
			return EINVAL;
		hash->bytes[i] |= digit;
	}

	hash->set = true;
	return 0;
}

/* binary to char */
static char
hash_b2c(unsigned char bin)
{
	bin &= 0xF;
	return (bin < 10) ? (bin + '0') : (bin + 'a' - 10);
}

void
hash_print(struct rrdp_hash *hash)
{
	array_index i;

	if (!hash->set) {
		printf("(unset)");
		return;
	}

	for (i = 0; i < RRDP_HASH_LEN; i++)
		printf("%c%c",
		    hash_b2c(hash->bytes[i] >> 4),
		    hash_b2c(hash->bytes[i]));
}

EVP_MD_CTX *
sha256_create(void)
{
	EVP_MD_CTX *hasher;

	hasher = EVP_MD_CTX_new();
	if (hasher == NULL)
		enomem_panic();

	return hasher;
}

int
sha256_init(EVP_MD_CTX *hasher)
{
	return EVP_DigestInit_ex(hasher, sha256.md, NULL)
	    ? 0
	    : pr_crypto_err("EVP_DigestInit_ex() failed");
}

int
sha256_update(EVP_MD_CTX *hasher, void const *bytes, size_t size)
{
	return EVP_DigestUpdate(hasher, bytes, size)
	    ? 0
	    : pr_crypto_err("EVP_DigestUpdate() failed");
}

/* hash length must be EVP_MAX_MD_SIZE */
int
sha256_finish(EVP_MD_CTX *hasher, unsigned char *hash)
{
	unsigned int hash_size;

	if (!EVP_DigestFinal_ex(hasher, hash, &hash_size))
		return pr_crypto_err("EVP_DigestFinal_ex() failed");

	if (hash_size != SHA256_DIGEST_LENGTH)
		return pr_err("libcrypto returned a %s hash sized %u bytes.",
		    sha256.name, hash_size);

	return 0;
}

int
sha256_check(EVP_MD_CTX *hasher, unsigned char const *expected,
    char const *type, char const *name)
{
	unsigned char actual[EVP_MAX_MD_SIZE];
	int error;

	error = sha256_finish(hasher, actual);
	if (error)
		return error;

	if (memcmp(expected, actual, SHA256_DIGEST_LENGTH) != 0)
		return pr_err("%s '%s' does not match its expected hash.",
		    type, name);

	return 0;
}
