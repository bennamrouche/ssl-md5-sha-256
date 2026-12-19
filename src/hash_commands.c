#include "ft_ssl.h"

/* The CLI uses this metadata without knowing the internal hash state. */
static const t_hash_spec g_md5 = {
	"md5", "MD5", sizeof(t_md5_ctx), 16, md5_init, md5_update, md5_final
};
static const t_hash_spec g_sha256 = {
	"sha256", "SHA256", sizeof(t_sha256_ctx), 32,
	sha256_init, sha256_update, sha256_final
};

int md5_command(int argc, char **argv)
{
	return run_hash_command(&g_md5, argc, argv);
}

int sha256_command(int argc, char **argv)
{
	return run_hash_command(&g_sha256, argc, argv);
}
