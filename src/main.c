#include "ft_ssl.h"
#include <unistd.h>

static const t_hash_spec g_commands[] = {
	{"md5", "MD5", 16, md5_init, md5_update, md5_final},
	{"sha256", "SHA256", 32, sha256_init, sha256_update, sha256_final}
};

static int strings_equal(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

static void print_usage(void)
{
	write_text(STDERR_FILENO, "usage: ft_ssl command [flags] [file/string]\n");
}

static void print_commands(void)
{
	write_text(STDERR_FILENO,
		"\nCommands:\nmd5\nsha256\n\nFlags:\n-p -q -r -s\n");
}

int main(int argc, char **argv)
{
	size_t i;

	if (argc < 2) {
		print_usage();
		return 1;
	}
	for (i = 0; i < sizeof(g_commands) / sizeof(g_commands[0]); i++) {
		if (strings_equal(argv[1], g_commands[i].command))
			return run_hash_command(&g_commands[i], argc - 1, argv + 1);
	}
	write_text(STDERR_FILENO, "ft_ssl: Error: '");
	write_text(STDERR_FILENO, argv[1]);
	write_text(STDERR_FILENO, "' is an invalid command.");
	print_commands();
	return 1;
}
