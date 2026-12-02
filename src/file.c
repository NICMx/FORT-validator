#define _DEFAULT_SOURCE 1 /* DT_REG et al */
#define _DARWIN_C_SOURCE 1 /* DT_REG et al */

#include "file.h"

#include <dirent.h>
#include <ftw.h>
#include <sys/queue.h>
#include <sys/types.h>

#include "alloc.h"
#include "common.h"
#include "config/mode.h"
#include "log.h"
#include "types/path.h"

int
file_open(char const *file_name, FILE **result, struct stat *stat)
{
	FILE *file;
	int error;

	file = fopen(file_name, "rb");
	if (file == NULL) {
		error = errno;
		pr_err("Could not open file '%s': %s", file_name,
		    strerror(error));
		return error;
	}

	if (fstat(fileno(file), stat) == -1) {
		error = errno;
		pr_err("fstat(%s) failed: %s", file_name, strerror(error));
		goto fail;
	}
	if (!S_ISREG(stat->st_mode)) {
		error = pr_err("'%s' does not seem to be a file.", file_name);
		goto fail;
	}

	*result = file;
	return 0;

fail:
	file_close(file);
	return error;
}

int
file_write(char const *file_name, char const *mode, FILE **result)
{
	FILE *file;
	int error;

	file = fopen(file_name, mode);
	if (file == NULL) {
		error = errno;
		pr_err("Could not open file '%s' for writing: %s",
		    file_name, strerror(error));
		*result = NULL;
		return error;
	}

	*result = file;
	return 0;
}

static int
write_file(char const *path, void const *bytes, size_t n)
{
	FILE *out;
	int error;

	error = file_write(path, "wb", &out);
	if (error)
		return error;

	errno = 0;
	if (fwrite(bytes, 1, n, out) != n) {
		error = errno;
		if (!error) /* Linux's man page does not mention errno */
			error = -1;
		pr_err("Cannot write %s: %s", path, strerror(error));
	}

	file_close(out);
	return error;
}

int
file_write_txt(char const *path, char const *txt)
{
	pr_trc("echo 'blah blah' > %s", path);
	return write_file(path, txt, strlen(txt));
}

int
file_write_bin(char const *path, unsigned char const *bytes, size_t n)
{
	return write_file(path, bytes, n);
}

void
file_close(FILE *file)
{
	if (fclose(file) == -1)
		pr_err("fclose() failed: %s", strerror(errno));
}

/*
 * If !is_binary, will append a null character. That's all.
 */
int
file_load(char const *file_name, struct file_contents *fc, bool is_binary)
{
	FILE *file;
	struct stat stat;
	size_t fread_result;
	int error;

	error = file_open(file_name, &file, &stat);
	if (error)
		return error;

	fc->buflen = stat.st_size;
	fc->buf = pmalloc(fc->buflen + !is_binary);

	if (!is_binary)
		fc->buf[stat.st_size] = '\0';

	fread_result = fread(fc->buf, 1, fc->buflen, file);
	if (fread_result < fc->buflen) {
		if (ferror(file)) {
			error = errno;
			/* errno on fread() is POSIX, not ISO C. */
			if (!error)
				error = EINVAL;
			pr_err("File read failure: %s", strerror(error));
			free(fc->buf);
			goto end;
		}

		/*
		 * As far as I can tell from the man page, fread() cannot return
		 * less bytes than requested like read() does. It's either
		 * "consumed everything", "EOF reached" or error.
		 */
		pr_crit("Likely programming error: fread() < file size (fr:%zu bs:%zu EOF:%d)",
		    fread_result, fc->buflen, feof(file));
		free(fc->buf);
		error = EINVAL;
		goto end;
	}

	error = 0;

end:
	file_close(file);
	return error;
}

void
file_free(struct file_contents *fc)
{
	free(fc->buf);
}

/* Wrapper for stat(), mostly for the sake of unit test mocking. */
int
file_stat_errno(char const *path)
{
	struct stat meta;
	return (stat(path, &meta) == 0) ? 0 : errno;
}

bool
file_isreg(char const *path)
{
	struct stat meta;
	return (stat(path, &meta) == 0) ? S_ISREG(meta.st_mode) : false;
}

bool
file_is_valid(char const *location, bool allow_file)
{
	struct stat attr;
	bool is_file, is_dir;
	bool result;

	if (stat(location, &attr) == -1) {
		pr_err("stat(%s) failed: %s", location, strerror(errno));
		return false;
	}

	is_file = allow_file && S_ISREG(attr.st_mode);
	is_dir = S_ISDIR(attr.st_mode);

	result = is_file || is_dir;
	if (!result)
		pr_err("'%s' does not seem to be a %s", location,
		    allow_file ? "file or directory" : "directory");

	return result;
}

char const *
file_basename(char const *path)
{
	char *slash;
	slash = strrchr(path, '/');
	return slash ? (slash + 1) : path;
}

/*
 * Like remove(), but don't care if the file is already deleted.
 */
int
file_rm_f(char const *path)
{
	int error;

	if (!path)
		return 0;

	pr_trc("rm -f %s", path);

	if (remove(path) < 0) {
		error = errno;
		if (error != ENOENT) {
			pr_wrn("Cannot remove '%s': %s", path, strerror(error));
			return error;
		}
	}

	return 0;
}

struct directory_node {
	char *path;
	bool visited;
	TAILQ_ENTRY(directory_node) lh;
};

TAILQ_HEAD(directory_nodes, directory_node);

static void
ditch_dirnode(struct directory_nodes *nodes, struct directory_node *node)
{
	TAILQ_REMOVE(nodes, node, lh);
	free(node->path);
	free(node);
}

/*
 * Similar to nftw().
 *
 * It doesn't require you to declare global variables, never chdir()s,
 * and never opens more than one file descriptor at a time.
 * This is done at the expense of possibly requiring somewhat more memory.
 * (One list node and string per directory in the tree, but far less than all
 * directory nodes will usually be allocated at the same time.)
 *
 * Always depth-first, files always traverse before their sibling directories.
 */
int
file_nftw(const char *root, nftw_cb cb, void *arg)
{
	struct directory_nodes dirnodes; /* Pending dirs */
	struct directory_node *dirnode, *addend;
	DIR *dir;
	struct dirent *file;
	int type;
	char *subpath;
	int error, traversal_error;

	dirnode = pmalloc(sizeof(struct directory_node));
	dirnode->path = pstrdup(root);
	dirnode->visited = false;

	TAILQ_INIT(&dirnodes);
	TAILQ_INSERT_HEAD(&dirnodes, dirnode, lh);

	traversal_error = 0;

	do {
		dirnode = TAILQ_LAST(&dirnodes, directory_nodes);

		if (dirnode->visited) {
			error = cb(dirnode->path, DT_DIR, arg);
			if (error)
				goto interrupted;

			ditch_dirnode(&dirnodes, dirnode);
			continue;
		}

		dir = opendir(dirnode->path);
		if (!dir) {
			error = errno;
			if (error == ENOTDIR) { /* Plausible on root */
				error = cb(dirnode->path, DT_UNKNOWN, arg);
				if (error)
					goto interrupted;
			} else {
				pr_trc("Cannot traverse through %s: %s",
				    dirnode->path, strerror(error));
				traversal_error = error;
			}

			ditch_dirnode(&dirnodes, dirnode);
			continue;
		}

		FOREACH_DIR_FILE(dir, file) {
			if (S_ISDOTS(file))
				continue;

			subpath = path_join(dirnode->path, file->d_name);

			type = file_type(file, subpath);
			if (type == DT_DIR) {
				addend = pmalloc(sizeof(struct directory_node));
				addend->path = subpath;
				addend->visited = false;
				TAILQ_INSERT_TAIL(&dirnodes, addend, lh);
			} else {
				error = cb(subpath, type, arg);
				free(subpath);
				if (error) {
					closedir(dir);
					goto interrupted;
				}
			}
		}

		error = errno;
		closedir(dir);
		if (error) {
			pr_trc("Cannot traverse through %s: %s",
			    dirnode->path, strerror(error));
			traversal_error = error;
		}

		dirnode->visited = true;
	} while (!TAILQ_EMPTY(&dirnodes));

	return traversal_error;

interrupted:
	while (!TAILQ_EMPTY(&dirnodes))
		ditch_dirnode(&dirnodes, TAILQ_FIRST(&dirnodes));
	return error;
}

static int
rm(const char *path, int type, void *arg)
{
	if (((type == DT_DIR) ? rmdir(path) : unlink(path)) < 0)
		pr_wrn("Cannot remove %s: %s", path, strerror(errno));
	return 0;
}

/* rm -rf $path */
int
file_rm_rf(char const *path)
{
	pr_trc("rm -rf %s", path);
	return file_nftw(path, rm, NULL);
}

/* If @force, don't treat EEXIST as an error. */
int
file_mkdir(char const *path, bool force)
{
	int error;

	pr_trc("mkdir %s%s", force ? "-f " : "", path);
	if (mkdir(path, CACHE_DIRMODE) < 0) {
		error = errno;
		if (!force || error != EEXIST) {
			pr_err("Cannot create '%s': %s",
			    path, strerror(error));
			return error;
		}
	}

	return 0;
}

int
file_mv(char const *from, char const *to)
{
	int error;

	pr_trc("mv %s %s", from, to);
	if (rename(from, to) < 0) {
		error = errno;
		pr_err("Cannot move %s to %s: %s", from, to, strerror(errno));
		return error;
	}

	return 0;
}

/*
 * Because of cseq_next()'s implementation, @prefix should not have a trailing
 * '/'.
 */
void
cseq_init(struct cache_sequence *seq, char const *prefix, unsigned long id,
    bool free_prefix)
{
	seq->pfx.str = (char *)prefix;
	seq->pfx.len = strlen(prefix);
	seq->next_id = id;
	seq->pathlen = seq->pfx.len + 4;
	seq->free_prefix = free_prefix;
}

int
json2cseq(struct cache_sequence *cseq, json_t *jfiles, char const *pfx,
    bool is_rsync)
{
	unsigned long max_id, id;
	char const *key, *idstr;
	json_t *value;

	max_id = 0;

	json_object_foreach(jfiles, key, value) {
		if (is_rsync) {
			idstr = str_skip(key, pfx);
			if (!idstr)
				continue;
			while (idstr[0] == '/')
				idstr++;
		} else {
			idstr = key;
		}

		if (hex2ulong(idstr, &id) != 0)
			return pr_err(
			    "The basename of '%s' is not a hex number.",
			    key
			);
		if (id > max_id)
			max_id = id;
	}

	cseq_init(cseq, pfx, max_id + 1, false);
	return 0;
}

void
cseq_cleanup(struct cache_sequence *seq)
{
	if (seq->free_prefix)
		free(seq->pfx.str);
}

char *
cseq_next(struct cache_sequence *seq, char const **id)
{
	char *path;
	int len;

	do {
		path = pmalloc(seq->pathlen);

		len = snprintf(path, seq->pathlen, "%s/%lX",
		    seq->pfx.str, seq->next_id);
		if (len < 0) {
			pr_err("Cannot compute new cache path: Unknown cause.");
			return NULL;
		}
		if (len < seq->pathlen) {
			seq->next_id++;
			if (id)
				*id = path + seq->pfx.len + 1;
			return path; /* Happy path */
		}

		seq->pathlen++;
		free(path);
	} while (true);
}

int
file_type(struct dirent *file, char const *filepath)
{
	struct stat st;

	if (file->d_type != DT_UNKNOWN)
		return file->d_type;

	if (lstat(filepath, &st) < 0) {
		pr_wrn("Directory entry '%s' cannot be lstat'd: %s",
		    filepath, strerror(errno));
		return DT_UNKNOWN;
	}
	if (S_ISREG(st.st_mode))
		return DT_REG;
	if (S_ISDIR(st.st_mode))
		return DT_DIR;

	return DT_UNKNOWN; /* Caller doesn't actually care */
}
