# ft_ssl mandatory specification

Source: `en.subject.pdf`, version 4.3, chapters III and V. This document covers the mandatory part only. The executable is named `ft_ssl` and is implemented in C on Linux.

## Build and constraints

- A `Makefile` provides `all`, `clean`, `fclean`, and `re` and builds `ft_ssl`.
- Implement MD5 and SHA-256 yourself. Do not call a hashing library, external hash executable, or a function that performs the assignment's work.
- The subject permits `open`, `close`, `read`, `write`, `malloc`, and `free`. Any additional C function needs a defensible reason.
- Handle malformed arguments, failed file operations, allocation failures, and I/O failures without crashes or invalid frees. Diagnostics should be sensible; exact error wording is not graded by the subject.

## Command interface

`./ft_ssl <md5|sha256> [flags] [files]`

With no command, print `usage: ft_ssl command [flags] [file/string]` (equivalent whitespace is acceptable). An unknown command reports an error and lists `md5`, `sha256`, and `-p -q -r -s`. Use a command table with function pointers for dispatch, as explicitly requested in the subject.

Both commands accept:

| Flag | Required behavior |
| --- | --- |
| `-p` | Hash stdin and echo it with the subject's `("text")= digest` presentation. In quiet mode, echo raw bytes and then print the digest. |
| `-q` | Print digest only, except that `-p` still echoes stdin. |
| `-r` | Print digest before the string or file label. |
| `-s value` | Hash the supplied string bytes. |

Process `-p`, `-s value`, and file operands in argument order. Once a file operand is encountered, later tokens are filenames, even if they start with `-` (the subject demonstrates `file -s bar` as three file attempts). `-q` and `-r` affect subsequent output and are not digest inputs. If no `-p`, `-s`, or file operand is supplied, hash stdin once. Do not read stdin merely because it is a pipe when explicit string/file operands are present.

The subject examples imply that `-p` consumes stdin once; repeated `-p` flags after EOF hash empty input. Its precise repeated-flag presentation is not specified, so document the chosen behavior in implementation and test it there.

## Output

For digest `hex` (lowercase), algorithm label `MD5` or `SHA256`, filename `file`, and string `value`:

| Input | Default | Reverse | Quiet |
| --- | --- | --- | --- |
| stdin without `-p` | `(stdin)= hex` | `(stdin)= hex` | `hex` |
| string | `ALGO ("value") = hex` | `hex "value"` | `hex` |
| file | `ALGO (file) = hex` | `hex file` | `hex` |

Each digest presentation ends with a newline. For normal `-p`, write `("`, stream stdin, omit a final LF from the displayed text if present, then write `")= hex`. The LF remains part of the hashed bytes. In quiet `-p`, echo every input byte unchanged and append `hex` on a new line. Keep output streaming and binary safe; digest bytes must not be changed by formatting.

Digest lengths are 32 hexadecimal characters for MD5 and 64 for SHA-256. Hash the exact input bytes, including embedded NULs and final newlines. Files and stdin must be read in chunks so input size does not depend on available RAM.

## Acceptance boundaries

- Empty input and strings; inputs around the 64-byte block boundary; binary files; multi-chunk files.
- Independent MD5/SHA-256 results equal their established reference vectors.
- Flag combinations and operand order match the examples in the subject.
- Missing `-s` value, unknown command, missing/unreadable file, and read/write errors produce controlled failure.

## Out of scope

The no-argument command reader, `exit`/`quit`, and additional algorithms are bonus features and are not part of this specification.
