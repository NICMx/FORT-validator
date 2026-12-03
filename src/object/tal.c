#include "object/tal.h"

#include <ctype.h>

#include "base64.h"
#include "config.h"
#include "file.h"
#include "log.h"
#include "object/certificate.h"
#include "task.h"
#include "types/fnstack.h"
#include "types/path.h"

static char *
find_newline(char *str)
{
	for (; true; str++) {
		if (str[0] == '\0')
			return NULL;
		if (str[0] == '\n')
			return str;
		if (str[0] == '\r' && str[1] == '\n')
			return str;
	}
}

static bool
is_blank(char const *str)
{
	for (; str[0] != '\0'; str++)
		if (!isspace(str[0]))
			return false;
	return true;
}

static int
parse_tal(struct tal *tal, char *fc /* File Content */)
{
	char *nl; /* New Line */
	bool cr; /* Carriage return */
	struct uri url;
	error_msg error;

	/* Comment section */
	while (fc[0] == '#') {
		nl = strchr(fc, '\n');
		if (!nl)
			goto premature;
		fc = nl + 1;
	}

	/* URI section */
	do {
		nl = find_newline(fc);
		if (!nl)
			goto premature;

		cr = (nl[0] == '\r');
		nl[0] = '\0';
		if (is_blank(fc))
			break;

		error = uri_init(&url, fc);
		if (!error) {
			if (uri_is_https(&url) || uri_is_rsync(&url))
				uris_add(&tal->urls, &url);
			else
				uri_cleanup(&url);
		} else {
			pr_trc("Ignoring URI '%s': %s", fc, error);
		}

		fc = nl + cr + 1;
		if (*fc == '\0')
			return pr_err("The TAL seems to be missing the public key.");
	} while (true);

	if (tal->urls.len == 0)
		return pr_err("There seems to be an empty/blank line before the end of the URI section.");

	/* subjectPublicKeyInfo section */
	if (!base64_decode(nl + cr + 1, 0, &tal->spki, &tal->spki_len))
		return pr_err("Cannot decode the public key.");

	return 0;

/* This label requires fc to make sense */
premature:
	return pr_err("The TAL seems to end prematurely at line '%s'.", fc);
}

static int
tal_init(struct tal *tal, char const *path)
{
	struct file_contents file;
	int error;

	error = file_load(path, &file, false);
	if (error)
		return error;

	tal->path = pstrdup(path);
	uris_init(&tal->urls);
	atomic_init(&tal->stats.vrps4, 0);
	atomic_init(&tal->stats.vrps6, 0);
	atomic_init(&tal->stats.rks, 0);
	atomic_init(&tal->stats.vaps, 0);

	error = parse_tal(tal, (char *)file.buf);
	if (error) {
		uris_cleanup(&tal->urls, uri_cleanup);
		free(tal->path);
	}

	file_free(&file);
	return error;
}

static void
tal_cleanup(struct tal *tal)
{
	free(tal->spki);
	uris_cleanup(&tal->urls, uri_cleanup);
	free(tal->path);
}

static validation_verdict
validate_ta(struct validation_thread *vt, struct tal *tal,
    struct cache_mapping const *ta_map)
{
	struct rpki_certificate *ta;
	validation_verdict vv;

	ta = pzalloc(sizeof(struct rpki_certificate));
	map_copy(&ta->map, ta_map);
	ta->tal = tal;
	atomic_init(&ta->refcount, 1);

	vv = cer_traverse(vt, ta, false);

	cer_free(ta);
	return vv;
}

static validation_verdict
try_urls(struct validation_thread *vt, struct tal *tal, char const *proto,
    validation_verdict (*get_querier)(struct uri const *, struct file_querier **))
{
	struct uri *url;
	struct file_querier *querier;
	struct cache_mapping map;
	validation_verdict vv;

	ARRAYLIST_FOREACH(&tal->urls, url) {
		if (!uri_is_proto(url, proto))
			continue;

		querier = NULL;
		vv = get_querier(url, &querier);
		if (vv == VV_BUSY)
			return VV_BUSY;
		if (vv == VV_FAIL)
			continue;

		map.url = *url;
		map.path = (char *)fquerier_map(querier);

		if (!map.path)
			continue; /* Nonexistent fallback */

		vv = validate_ta(vt, tal, &map);
		if (vv == VV_CONTINUE)
			fquerier_commit(querier);

		fquerier_free(querier);

		if (vv == VV_CONTINUE || vv == VV_BUSY)
			return vv;
	}

	pr_trc("TAL: No %.5s URIs succeeded.", proto);
	return VV_FAIL;
}

validation_verdict
tal_traverse(struct validation_thread *vt, struct tal *tal)
{
	validation_verdict vv;

	fnstack_push(file_basename(tal->path));

	/* Online attempts */
	pr_trc("Trying HTTP refresh.");
	vv = try_urls(vt, tal, "https:", fquery_refresh_https);
	if (vv != VV_FAIL)
		goto pop;
	pr_trc("Trying rsync refresh.");
	vv = try_urls(vt, tal, "rsync:", fquery_refresh_rsync);
	if (vv != VV_FAIL)
		goto pop;
	/* Offline fallback attempts */
	pr_trc("Trying HTTP fallback.");
	vv = try_urls(vt, tal, "https:", fquery_fallback_https);
	if (vv != VV_FAIL)
		goto pop;
	pr_trc("Trying rsync fallback.");
	vv = try_urls(vt, tal, "rsync:", fquery_fallback_rsync);
	if (vv != VV_FAIL)
		goto pop;

	pr_err("None of the TAL URIs yielded a successful traversal.");
	vv = VV_FAIL;
pop:
	fnstack_pop();
	return vv;
}

static int
load_tal(char const *filename, void *_tals)
{
	struct tals *tals = _tals;
	int error;

	if ((tals->count + 1) >= tals->capacity) {
		tals->capacity *= 2;
		tals->array = prealloc(tals->array,
		    tals->capacity * sizeof(struct tal));
	}

	error = tal_init(&tals->array[tals->count], filename);
	if (error)
		return error;

	tals->count++;
	return 0;
}

struct tals
tals_load(void)
{
	struct tals result;

	result.capacity = 5;
	result.array = pmalloc(result.capacity * sizeof(struct tal));
	result.count = 0;

	if (foreach_file(fortcfg.tal, ".tal", true, load_tal, &result) != 0) {
		tals_cleanup(&result);
		memset(&result, 0, sizeof(result));
	}

	return result;
}

void
tals_cleanup(struct tals *tals)
{
	array_index t;
	for (t = 0; t < tals->count; t++)
		tal_cleanup(&tals->array[t]);
}
