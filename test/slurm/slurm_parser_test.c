#include "alloc.c"
#include "json_util.c"
#include "slurm/slurm_parser.c"
#include "types/address.c"

#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mock.c"

MOCK_INT(db_slurm_add_prefix_filter, 0, struct db_slurm *db,
    struct slurm_prefix *prefix)
MOCK_INT(db_slurm_add_prefix_assertion, 0, struct db_slurm *db,
    struct slurm_prefix *prefix)
MOCK_INT(db_slurm_add_bgpsec_filter, 0, struct db_slurm *db,
    struct slurm_bgpsec *bgpsec)
MOCK_INT(db_slurm_add_bgpsec_assertion, 0, struct db_slurm *db,
    struct slurm_bgpsec *bgpsec)
MOCK_VOID(db_slurm_start_cache, struct db_slurm *db)
MOCK_VOID(db_slurm_flush_cache, struct db_slurm *db)
MOCK_INT(validate_certificate_public_key_algorithm_bgpsec, 0,
    X509_ALGOR *alg)
MOCK_FALSE(base64url_decode, char const *str, unsigned char **result,
    size_t *result_len)

/*
 * Writes the SLURM document to a temporary file and parses it.
 */
static int
parse_slurm(char const *filters, char const *assertions)
{
	char path[] = "slurm_parser_test_XXXXXX";
	char json[1024];
	FILE *file;
	int fd, error;
	struct db_slurm *db = NULL;

	fd = mkstemp(path);
	ck_assert_int_ne(-1, fd);
	file = fdopen(fd, "w");
	ck_assert_ptr_ne(NULL, file);

	snprintf(json, sizeof(json),
	    "{\"slurmVersion\": 1,"
	    " \"validationOutputFilters\": {"
	    "  \"prefixFilters\": [%s],"
	    "  \"bgpsecFilters\": []"
	    " },"
	    " \"locallyAddedAssertions\": {"
	    "  \"prefixAssertions\": [%s],"
	    "  \"bgpsecAssertions\": []"
	    " }}",
	    filters, assertions);
	ck_assert_int_ne(EOF, fputs(json, file));
	ck_assert_int_eq(0, fclose(file));

	error = slurm_parse(path, db);
	unlink(path);
	return error;
}

START_TEST(empty_prefix_filter_is_rejected)
{
	ck_assert_int_ne(0,
	    parse_slurm("{\"prefix\": \"\"}", ""));
}
END_TEST

START_TEST(slash_only_prefix_filter_is_rejected)
{
	ck_assert_int_ne(0,
	    parse_slurm("{\"prefix\": \"/\"}", ""));
}
END_TEST

START_TEST(empty_prefix_assertion_is_rejected)
{
	ck_assert_int_ne(0,
	    parse_slurm("", "{\"prefix\": \"\", \"asn\": 64496}"));
}
END_TEST

START_TEST(valid_prefix_filter_is_accepted)
{
	ck_assert_int_eq(0,
	    parse_slurm("{\"prefix\": \"192.0.2.0/24\"}", ""));
}
END_TEST

static Suite *
slurm_parser_suite(void)
{
	Suite *suite;
	TCase *core;

	core = tcase_create("prefix");
	tcase_add_test(core, empty_prefix_filter_is_rejected);
	tcase_add_test(core, slash_only_prefix_filter_is_rejected);
	tcase_add_test(core, empty_prefix_assertion_is_rejected);
	tcase_add_test(core, valid_prefix_filter_is_accepted);

	suite = suite_create("SLURM parser");
	suite_add_tcase(suite, core);
	return suite;
}

int
main(void)
{
	Suite *suite;
	SRunner *runner;
	int tests_failed;

	suite = slurm_parser_suite();

	runner = srunner_create(suite);
	srunner_run_all(runner, CK_NORMAL);
	tests_failed = srunner_ntests_failed(runner);
	srunner_free(runner);

	return (tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
