#include "ft_ssl.h"
#include <unistd.h>

typedef struct s_command_entry {
	const char *name;
	t_command run;
} t_command_entry;

/* Adding a command means registering its name and handler here. */
static const t_command_entry g_commands[] = {
	{"md5", md5_command},
	{"sha256", sha256_command}
};

static size_t string_length(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

static void write_text(int fd, const char *s)
{
	(void)write(fd, s, string_length(s));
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
	i = 0;
	/* Dispatch through the table so main stays independent of command logic. */
	while (i < sizeof(g_commands) / sizeof(g_commands[0])) {
		if (string_length(argv[1]) == string_length(g_commands[i].name)) {
			size_t j = 0;
			while (argv[1][j] && argv[1][j] == g_commands[i].name[j])
				j++;
			if (!argv[1][j])
				return g_commands[i].run(argc - 1, argv + 1);
		}
		i++;
	}
	write_text(STDERR_FILENO, "ft_ssl: Error: '");
	write_text(STDERR_FILENO, argv[1]);
	write_text(STDERR_FILENO, "' is an invalid command.");
	print_commands();
	return 1;
}
