#ifndef FT_SSL_H
#define FT_SSL_H

#include <stddef.h>
#include <stdint.h>

typedef struct s_md5_ctx {
	uint32_t state[4];       /* Four chaining words, updated once per block. */
	uint64_t total_bytes;    /* Original message length, before final padding. */
	unsigned char block[64]; /* Partial 512-bit block carried across updates. */
	size_t block_len;
} t_md5_ctx;

typedef struct s_sha256_ctx {
	uint32_t state[8];      /* Eight chaining words. */
	uint64_t total_bytes;   /* Original message length, before final padding. */
	unsigned char block[64]; /* Partial 512-bit block carried across updates. */
	size_t block_len;
} t_sha256_ctx;

/* Common algorithm contract: initialize, accept arbitrary chunks, finalize. */
typedef void (*t_hash_init)(void *ctx);
typedef void (*t_hash_update)(void *ctx, const unsigned char *data, size_t len);
typedef void (*t_hash_final)(void *ctx, unsigned char *digest);
typedef int (*t_command)(int argc, char **argv);

typedef struct s_hash_spec {
	const char *command;
	const char *display_name;
	size_t context_size;
	size_t digest_size;
	t_hash_init init;
	t_hash_update update;
	t_hash_final final;
} t_hash_spec;

void md5_init(void *ctx);
void md5_update(void *ctx, const unsigned char *data, size_t len);
void md5_final(void *ctx, unsigned char *digest);
void sha256_init(void *ctx);
void sha256_update(void *ctx, const unsigned char *data, size_t len);
void sha256_final(void *ctx, unsigned char *digest);

int md5_command(int argc, char **argv);
int sha256_command(int argc, char **argv);
int run_hash_command(const t_hash_spec *spec, int argc, char **argv);

#endif
