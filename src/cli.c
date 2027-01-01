#include "ft_ssl.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#define IO_BUFFER_SIZE 4096

typedef enum e_input { INPUT_STDIN, INPUT_ECHO, INPUT_STRING, INPUT_FILE } t_input;

typedef struct s_options {
	int quiet;
	int reverse;
} t_options;

static size_t text_length(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

static int write_all(int fd, const void *data, size_t len)
{
	const unsigned char *bytes = (const unsigned char *)data;
	size_t written = 0;
	ssize_t result;

	/* write() may complete only part of the request, so keep advancing. */
	while (written < len) {
		result = write(fd, bytes + written, len - written);
		if (result < 0 && errno == EINTR)
			continue;
		if (result <= 0)
			return -1;
		written += (size_t)result;
	}
	return 0;
}

int write_text(int fd, const char *s)
{
	return write_all(fd, s, text_length(s));
}

static int report_io_error(const char *algorithm, const char *name,
	const char *operation)
{
	int error = errno;

	write_text(STDERR_FILENO, "ft_ssl: ");
	write_text(STDERR_FILENO, algorithm);
	write_text(STDERR_FILENO, ": ");
	write_text(STDERR_FILENO, name);
	write_text(STDERR_FILENO, ": ");
	write_text(STDERR_FILENO, operation);
	write_text(STDERR_FILENO, ": ");
	write_text(STDERR_FILENO, strerror(error));
	write_text(STDERR_FILENO, "\n");
	return -1;
}

static void report_argument_error(const char *algorithm, const char *message)
{
	write_text(STDERR_FILENO, "ft_ssl: ");
	write_text(STDERR_FILENO, algorithm);
	write_text(STDERR_FILENO, ": ");
	write_text(STDERR_FILENO, message);
	write_text(STDERR_FILENO, "\n");
}

static void bytes_to_hex(const unsigned char *bytes, size_t len, char *hex)
{
	static const char digits[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		hex[2 * i] = digits[bytes[i] >> 4];
		hex[2 * i + 1] = digits[bytes[i] & 15];
	}
	hex[2 * len] = '\0';
}

static int print_line(const char *parts[])
{
	for (size_t i = 0; parts[i]; i++) {
		if (write_text(STDOUT_FILENO, parts[i]) < 0)
			return -1;
	}
	return write_text(STDOUT_FILENO, "\n");
}

static int print_digest(const t_hash_spec *spec, const t_options *options,
	t_input kind, const char *name, const char *hex)
{
	const char *quote = kind == INPUT_STRING ? "\"" : "";

	if (options->quiet)
		return print_line((const char *[]){hex, NULL});
	if (kind == INPUT_ECHO)
		return print_line((const char *[]){"\")= ", hex, NULL});
	if (kind == INPUT_STDIN) {
		if (options->reverse)
			return print_line((const char *[]){hex, NULL});
		return print_line((const char *[]){"(stdin)= ", hex, NULL});
	}
	if (options->reverse)
		return print_line((const char *[]){hex, " ", quote, name, quote, NULL});
	return print_line((const char *[]){spec->display_name, " (", quote,
		name, quote, ") = ", hex, NULL});
}

static int finish_hash(const t_hash_spec *spec, t_hash_ctx *ctx,
	const t_options *options, t_input kind, const char *name)
{
	unsigned char digest[32];
	char hex[65];

	spec->final(ctx, digest);
	bytes_to_hex(digest, spec->digest_size, hex);
	if (print_digest(spec, options, kind, name, hex) < 0)
		return report_io_error(spec->command, "stdout", "write");
	return 0;
}

/* In quoted -p output, omit only the final newline, even across reads. */
static int echo_chunk(const unsigned char *buffer, size_t length,
	int quiet, int *pending_newline)
{
	if (quiet)
		return write_all(STDOUT_FILENO, buffer, length);
	if (*pending_newline && write_text(STDOUT_FILENO, "\n") < 0)
		return -1;
	*pending_newline = buffer[length - 1] == '\n';
	if (*pending_newline)
		length--;
	return write_all(STDOUT_FILENO, buffer, length);
}

static int hash_stream(const t_hash_spec *spec, int fd,
	const t_options *options, t_input kind, const char *name)
{
	unsigned char buffer[IO_BUFFER_SIZE];
	t_hash_ctx ctx;
	ssize_t count;
	int pending_newline = 0;

	spec->init(&ctx);
	if (kind == INPUT_ECHO && !options->quiet
		&& write_text(STDOUT_FILENO, "(\"") < 0)
		return report_io_error(spec->command, "stdout", "write");
	while (1) {
		count = read(fd, buffer, sizeof(buffer));
		if (count < 0 && errno == EINTR)
			continue;
		if (count < 0)
			return report_io_error(spec->command, name, "read");
		if (count == 0)
			break;
		spec->update(&ctx, buffer, (size_t)count);
		if (kind == INPUT_ECHO
			&& echo_chunk(buffer, (size_t)count, options->quiet, &pending_newline) < 0)
			return report_io_error(spec->command, "stdout", "write");
	}
	return finish_hash(spec, &ctx, options, kind, name);
}

static int hash_string(const t_hash_spec *spec, const char *value,
	const t_options *options)
{
	t_hash_ctx ctx;

	spec->init(&ctx);
	spec->update(&ctx, (const unsigned char *)value, text_length(value));
	return finish_hash(spec, &ctx, options, INPUT_STRING, value);
}

static int hash_file(const t_hash_spec *spec, const char *path,
	const t_options *options)
{
	int fd = open(path, O_RDONLY);
	int result;

	if (fd < 0)
		return report_io_error(spec->command, path, "open");
	result = hash_stream(spec, fd, options, INPUT_FILE, path);
	if (close(fd) < 0) {
		report_io_error(spec->command, path, "close");
		result = -1;
	}
	return result;
}

int run_hash_command(const t_hash_spec *spec, int argc, char **argv)
{
	t_options options = {0, 0};
	int i = 1;
	int has_explicit_input = 0;
	int failed = 0;
	const char *arg;

	/* Flags before the first file affect output; all later tokens are paths. */
	while (i < argc) {
		arg = argv[i];
		if (arg[0] != '-' || !arg[1] || arg[2])
			break;
		if (arg[1] == 'q')
			options.quiet = 1;
		else if (arg[1] == 'r')
			options.reverse = 1;
		else if (arg[1] == 'p') {
			if (hash_stream(spec, STDIN_FILENO, &options, INPUT_ECHO, "stdin") < 0)
				failed = 1;
			has_explicit_input = 1;
		} else if (arg[1] == 's') {
			if (++i == argc) {
				report_argument_error(spec->command,
					"option -s requires a string argument");
				return 1;
			}
			if (hash_string(spec, argv[i], &options) < 0)
				failed = 1;
			has_explicit_input = 1;
		} else
			break;
		i++;
	}
	if (!has_explicit_input && i == argc)
		return hash_stream(spec, STDIN_FILENO, &options, INPUT_STDIN, "stdin") < 0;
	for (; i < argc; i++) {
		if (hash_file(spec, argv[i], &options) < 0)
			failed = 1;
	}
	return failed;
}
