#include "ft_ssl.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IO_BUFFER_SIZE 4096

typedef enum e_input { INPUT_STDIN, INPUT_PIPE, INPUT_STRING, INPUT_FILE } t_input;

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

static int write_text(int fd, const char *s)
{
	return write_all(fd, s, text_length(s));
}

static void report_io_error(const char *algorithm, const char *name,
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

static int print_digest(const t_hash_spec *spec, const t_options *options,
	t_input kind, const char *name, const unsigned char *digest)
{
	char hex[65];
	int rc = 0;

	bytes_to_hex(digest, spec->digest_size, hex);
	if (options->quiet) {
		rc = write_text(STDOUT_FILENO, hex);
	} else if (kind == INPUT_PIPE) {
		rc = write_text(STDOUT_FILENO, "\")= ");
		if (!rc) rc = write_text(STDOUT_FILENO, hex);
	} else if (kind == INPUT_STRING) {
		if (options->reverse) {
			rc = write_text(STDOUT_FILENO, hex);
			if (!rc) rc = write_text(STDOUT_FILENO, " \"");
			if (!rc) rc = write_text(STDOUT_FILENO, name);
			if (!rc) rc = write_text(STDOUT_FILENO, "\"");
		} else {
			rc = write_text(STDOUT_FILENO, spec->display_name);
			if (!rc) rc = write_text(STDOUT_FILENO, " (\"");
			if (!rc) rc = write_text(STDOUT_FILENO, name);
			if (!rc) rc = write_text(STDOUT_FILENO, "\") = ");
			if (!rc) rc = write_text(STDOUT_FILENO, hex);
		}
	} else if (kind == INPUT_FILE) {
		if (options->reverse) {
			rc = write_text(STDOUT_FILENO, hex);
			if (!rc) rc = write_text(STDOUT_FILENO, " ");
			if (!rc) rc = write_text(STDOUT_FILENO, name);
		} else {
			rc = write_text(STDOUT_FILENO, spec->display_name);
			if (!rc) rc = write_text(STDOUT_FILENO, " (");
			if (!rc) rc = write_text(STDOUT_FILENO, name);
			if (!rc) rc = write_text(STDOUT_FILENO, ") = ");
			if (!rc) rc = write_text(STDOUT_FILENO, hex);
		}
	} else {
		if (options->reverse)
			rc = write_text(STDOUT_FILENO, hex);
		else {
			rc = write_text(STDOUT_FILENO, "(stdin)= ");
			if (!rc) rc = write_text(STDOUT_FILENO, hex);
		}
	}
	if (!rc)
		rc = write_text(STDOUT_FILENO, "\n");
	return rc;
}

static int read_job(const t_hash_spec *spec, int fd, int echo,
	const t_options *options, t_input kind, const char *name)
{
	unsigned char buffer[IO_BUFFER_SIZE];
	unsigned char digest[32];
	unsigned char pending = 0;
	int has_pending = 0;
	void *ctx;
	ssize_t count;
	int failed = 0;

	ctx = malloc(spec->context_size);
	if (!ctx) {
		report_io_error(spec->command, name, "allocation");
		return -1;
	}
	spec->init(ctx);
	/*
	 * Normal -p prints the subject's quoted form. Keep the last byte pending
	 * until EOF so one final LF can be hidden from display but hashed verbatim.
	 */
	if (echo && !options->quiet && write_text(STDOUT_FILENO, "(\"") < 0) {
		report_io_error(spec->command, "stdout", "write");
		free(ctx);
		return -1;
	}
	while (1) {
		count = read(fd, buffer, sizeof(buffer));
		if (count < 0 && errno == EINTR)
			continue;
		if (count < 0) {
			report_io_error(spec->command, name, "read");
			failed = 1;
			break;
		}
		if (count == 0)
			break;
		/* Hash the original bytes before any display-only -p handling. */
		spec->update(ctx, buffer, (size_t)count);
		if (echo) {
			if (options->quiet) {
				if (write_all(STDOUT_FILENO, buffer, (size_t)count) < 0)
					failed = 1;
			} else {
				size_t emit_len = (size_t)count;
				if (has_pending && write_all(STDOUT_FILENO, &pending, 1) < 0)
					failed = 1;
				if (!failed && emit_len > 1
					&& write_all(STDOUT_FILENO, buffer, emit_len - 1) < 0)
					failed = 1;
				if (!failed) {
					pending = buffer[emit_len - 1];
					has_pending = 1;
				}
			}
			if (failed) {
				report_io_error(spec->command, name, "write");
				break;
			}
		}
	}
	if (!failed) {
		if (echo && !options->quiet && has_pending && pending != '\n'
			&& write_all(STDOUT_FILENO, &pending, 1) < 0) {
			report_io_error(spec->command, "stdout", "write");
			failed = 1;
		}
	}
	if (!failed) {
		spec->final(ctx, digest);
		if (print_digest(spec, options, kind, name, digest) < 0) {
			report_io_error(spec->command, "stdout", "write");
			failed = 1;
		}
	}
	free(ctx);
	return failed ? -1 : 0;
}

static int hash_string(const t_hash_spec *spec, const char *value,
	const t_options *options)
{
	void *ctx = malloc(spec->context_size);
	unsigned char digest[32];
	int failed = 0;

	if (!ctx) {
		report_io_error(spec->command, "string", "allocation");
		return -1;
	}
	/* Strings use the same algorithm interface as streamed file input. */
	spec->init(ctx);
	spec->update(ctx, (const unsigned char *)value, text_length(value));
	spec->final(ctx, digest);
	if (print_digest(spec, options, INPUT_STRING, value, digest) < 0) {
		report_io_error(spec->command, "stdout", "write");
		failed = 1;
	}
	free(ctx);
	return failed ? -1 : 0;
}

static int hash_file(const t_hash_spec *spec, const char *path,
	const t_options *options)
{
	int fd = open(path, O_RDONLY);
	int result;

	if (fd < 0) {
		report_io_error(spec->command, path, "open");
		return -1;
	}
	result = read_job(spec, fd, 0, options, INPUT_FILE, path);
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
	int have_job = 0;
	int failed = 0;
	int files_started = 0;

	/* Flags before the first file affect output; all later tokens are paths. */
	while (i < argc) {
		if (!files_started && argv[i][0] == '-' && argv[i][1] == 'q'
			&& argv[i][2] == '\0') {
			options.quiet = 1;
		} else if (!files_started && argv[i][0] == '-' && argv[i][1] == 'r'
			&& argv[i][2] == '\0') {
			options.reverse = 1;
		} else if (!files_started && argv[i][0] == '-' && argv[i][1] == 'p'
			&& argv[i][2] == '\0') {
			if (read_job(spec, STDIN_FILENO, 1, &options, INPUT_PIPE, "stdin") < 0)
				failed = 1;
			have_job = 1;
		} else if (!files_started && argv[i][0] == '-' && argv[i][1] == 's'
			&& argv[i][2] == '\0') {
			if (i + 1 >= argc) {
				report_argument_error(spec->command,
					"option -s requires a string argument");
				return 1;
			}
			if (hash_string(spec, argv[i + 1], &options) < 0)
				failed = 1;
			have_job = 1;
			i++;
		} else {
			files_started = 1;
			if (hash_file(spec, argv[i], &options) < 0)
				failed = 1;
			have_job = 1;
		}
		i++;
	}
	if (!have_job
		&& read_job(spec, STDIN_FILENO, 0, &options, INPUT_STDIN, "stdin") < 0)
		failed = 1;
	return failed ? 1 : 0;
}
