#include <check.h>

#include "alloc.c"
#include "mock.c"
#include "slurm/slurm_parser.c"
#include "types/address.c"

#define ck_pfx4(in, addr, plen)					\
	memset(&vrp, 0, sizeof(vrp));				\
	ck_assert_int_eq(0, str2pfx(in, &vrp));			\
	ck_assert_int_eq(AF_INET, vrp.addr_fam);		\
	ck_assert_uint_eq(addr, ntohl(vrp.prefix.v4.s_addr));	\
	ck_assert_uint_eq(plen, vrp.prefix_length);

#define ck_pfx_err(in)						\
	memset(&vrp, 0, sizeof(vrp));				\
	ck_assert_int_eq(EINVAL, str2pfx(in, &vrp));

START_TEST(test_str2pfx)
{
	struct vrp vrp;

	ck_pfx4("192.0.2.0/24", 0xc0000200, 24);
	ck_pfx_err("192.0.2.1/24");
	ck_pfx_err("192.0.2.0");
	ck_pfx_err("24");
	ck_pfx_err("potato");
	ck_pfx_err("");
	ck_pfx_err("/");
}
END_TEST

static Suite *
create_suite(void)
{
	Suite *suite;
	TCase *core;

	core = tcase_create("parsers");
	tcase_add_test(core, test_str2pfx);

	suite = suite_create("slurm parser");
	suite_add_tcase(suite, core);
	return suite;
}

int
main(int argc, char **argv)
{
	SRunner *runner;
	int tests_failed;

	runner = srunner_create(create_suite());
	srunner_run_all(runner, CK_NORMAL);
	tests_failed = srunner_ntests_failed(runner);
	srunner_free(runner);

	return (tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
