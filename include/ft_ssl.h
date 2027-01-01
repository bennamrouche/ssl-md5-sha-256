#ifndef FT_SSL_H
#define FT_SSL_H

#include <stddef.h>
#include <stdint.h>

typedef struct s_hash_ctx {
	uint32_t state[8]; /* MD5 uses the first four words. */
	uint64_t total_bytes;
	unsigned char block[64];
	size_t block_len;
} t_hash_ctx;

/* Common algorithm contract: initialize, accept arbitrary chunks, finalize. */
typedef void (*t_hash_init)(t_hash_ctx *ctx);
typedef void (*t_hash_update)(t_hash_ctx *ctx, const unsigned char *data, size_t len);
typedef void (*t_hash_final)(t_hash_ctx *ctx, unsigned char *digest);

typedef struct s_hash_spec {
	const char *command;
	const char *display_name;
	size_t digest_size;
	t_hash_init init;
	t_hash_update update;
	t_hash_final final;
} t_hash_spec;

void md5_init(t_hash_ctx *ctx);
void md5_update(t_hash_ctx *ctx, const unsigned char *data, size_t len);
void md5_final(t_hash_ctx *ctx, unsigned char *digest);
void sha256_init(t_hash_ctx *ctx);
void sha256_update(t_hash_ctx *ctx, const unsigned char *data, size_t len);
void sha256_final(t_hash_ctx *ctx, unsigned char *digest);

int write_text(int fd, const char *text);
int run_hash_command(const t_hash_spec *spec, int argc, char **argv);

#endif
