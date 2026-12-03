#ifndef SRC_FILE_H_
#define SRC_FILE_H_

#include <dirent.h>
#include <errno.h>
#include <jansson.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "types/str.h"

/* Decent generic buffer size for reading */
#define FILE_READ_BUFFER_SIZE 4096

/*
 * The entire contents of the file, loaded into a buffer.
 *
 * Instances of this struct are expected to live in the stack.
 */
struct file_contents {
	unsigned char *buf;
	size_t buflen;
};

int file_open(char const *, FILE **, struct stat *);
int file_write(char const *, char const *, FILE **);
int file_write_txt(char const *, char const *);
int file_write_bin(char const *, unsigned char const *, size_t);
void file_close(FILE *);

int file_load(char const *, struct file_contents *, bool);
void file_free(struct file_contents *);

int file_stat_errno(char const *);
bool file_isreg(char const *);
bool file_is_valid(char const *, bool);
char const *file_basename(char const *);

typedef int (*nftw_cb)(const char *, int, void *);
int file_nftw(const char *, nftw_cb, void *);

int file_rm_f(char const *);
int file_rm_rf(char const *);
int file_mkdir(char const *, bool);
int file_mv(char const *, char const *);

struct cache_sequence {
	struct sized_string pfx;
	unsigned long next_id;
	size_t pathlen;			/* Size to allocate */
	bool free_prefix;
};

void cseq_init(struct cache_sequence *, char const *, unsigned long, bool);
int json2cseq(struct cache_sequence *, json_t *, char const *, bool);
void cseq_cleanup(struct cache_sequence *);
char *cseq_next(struct cache_sequence *, char const **);

/*
 * Remember that this API is awkward:
 *
 * 1. Check errno after the loop.
 * 2. Probably also check S_ISDOTS() during the loop.
 * 3. Do closedir() even on error.
 */
#define FOREACH_DIR_FILE(dir, file) for (				\
		errno = 0, file = readdir(dir);				\
		file != NULL;						\
		errno = 0, file = readdir(dir)				\
	)

#define S_ISDOTS(file) \
	(strcmp((file)->d_name, ".") == 0 || strcmp((file)->d_name, "..") == 0)

int file_type(struct dirent *, char const *);

#endif /* SRC_FILE_H_ */
