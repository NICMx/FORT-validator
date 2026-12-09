if USE_TESTS

# Reminder: `make check`

# If you want to only run one test, do `make check TESTS=<test>`.
# Example: `make check TESTS=address`

# Once compiled, you can also just run the test directly: `./address.test`
# You can easily see standard output and error this way.

# Reminder: Automake will automatically add this to any targets where
# <mumble>_CFLAGS is not defined.
# Otherwise it must be included manually:
# 	mumble_mumble_CFLAGS = ${AM_CFLAGS} flag1 flag2 flag3 ...
AM_CFLAGS =  -Wall -Wpedantic -Wno-gnu-zero-variadic-macro-arguments
# Strip unused symbols (Reduces the need for superfluous #includes & mocks)
AM_CFLAGS += -Os -flto
AM_CFLAGS += -std=c99 -D_XOPEN_SOURCE=700
# Most (if not all) tests need common.c, which needs timegm()
AM_CFLAGS += -D_DEFAULT_SOURCE=1 -D_DARWIN_C_SOURCE=1
AM_CFLAGS += -I../src -DUNIT_TESTING
AM_CFLAGS += ${CHECK_CFLAGS} ${JANSSON_CFLAGS}
# AM_LDFLAGS isn't working on Linux, and "AM_LDADD" is not idiomatic
# automake. (autotools will reprehend us if we declare it.)


check_PROGRAMS =		address.test
address_test_SOURCES =		types/address_test.c
address_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		asn1_int.test
asn1_int_test_SOURCES =		asn1/asn1c/INTEGER_t_test.c
asn1_int_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		asn1_stream.test
asn1_stream_test_SOURCES =	asn1/asn1c/asn1stream_test.c
asn1_stream_test_LDADD =	${CHECK_LIBS} ${JANSSON_LIBS}

check_PROGRAMS +=		base64.test
base64_test_SOURCES =		base64_test.c
base64_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		cache.test
cache_test_SOURCES =		cache_test.c
cache_test_LDADD =		${CHECK_LIBS} ${JANSSON_LIBS}

check_PROGRAMS +=		common.test
common_test_SOURCES =		common_test.c
common_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		fnstack.test
fnstack_test_SOURCES =		types/fnstack_test.c
fnstack_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		vpt.test
vpt_test_SOURCES =		rtr/db/vpt_test.c
vpt_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		hash.test
hash_test_SOURCES =		hash_test.c
hash_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		mft.test
mft_test_SOURCES =		object/manifest_test.c
mft_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		path.test
path_test_SOURCES =		types/path_test.c
path_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		pdu_handler.test
pdu_handler_test_SOURCES =	rtr/pdu_handler_test.c
pdu_handler_test_LDADD =	${CHECK_LIBS} ${JANSSON_LIBS}

check_PROGRAMS +=		pdu_sender.test
pdu_sender_test_SOURCES =	rtr/pdu_sender_test.c
pdu_sender_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		pdu_stream.test
pdu_stream_test_SOURCES =	rtr/pdu_stream_test.c
pdu_stream_test_LDADD =		${CHECK_LIBS} ${JANSSON_LIBS}

check_PROGRAMS +=		rrdp.test
rrdp_test_SOURCES =		rrdp_test.c
rrdp_test_LDADD =		${CHECK_LIBS} ${JANSSON_LIBS}

check_PROGRAMS +=		rrdp_xml.test
rrdp_xml_test_SOURCES =		rrdp_xml_test.c
rrdp_xml_test_LDADD =		${CHECK_LIBS} ${JANSSON_LIBS}

#check_PROGRAMS +=		rsync.test
#rsync_test_SOURCES =		rsync_test.c
#rsync_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		rtr.test
rtr_test_SOURCES =		rtr/rtr_test.c
rtr_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		serial.test
serial_test_SOURCES =		types/serial_test.c
serial_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		slurm_parser.test
slurm_parser_test_SOURCES =	slurm/slurm_parser_test.c
slurm_parser_test_LDADD =	${CHECK_LIBS}

check_PROGRAMS +=		task.test
task_test_SOURCES =		task_test.c
task_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		uri.test
uri_test_SOURCES =		types/uri_test.c
uri_test_LDADD =		${CHECK_LIBS}

check_PROGRAMS +=		uthash.test
uthash_test_SOURCES =		types/uthash_test.c
uthash_test_LDADD =		${CHECK_LIBS}


TESTS = ${check_PROGRAMS}


EXTRA_DIST  = mock.c mock.h

clean-local:
	rm -rf tmp/ # test sandboxes

endif
