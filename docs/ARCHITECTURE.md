# Mandatory architecture and flow

For a code walkthrough and algorithm details, see [How `ft_ssl` works](ALGORITHMS.md).

## Modules

```text
main / command table
  -> argument parser and ordered jobs
  -> input reader (stdin, string, file)
  -> hash interface (init, update, final)
       -> MD5 transform
       -> SHA-256 transform
  -> output formatter / diagnostics
```

Suggested C boundaries (names are illustrative): `main.c`, `cli.c`, `io.c`, `digest.c`, `md5.c`, `sha256.c`, `format.c`, and headers in `include/`. Keep the hash algorithms independent of flags, filenames, and output. A digest descriptor can contain its command name, display name, digest length, context size, and `init`/`update`/`final` function pointers. This allows later commands to be registered without adding a chain of command-specific branches.

## Data ownership

- The parser walks `argv` without copying strings. It emits/executes jobs in order and holds current `quiet` and `reverse` state.
- Each job creates a fresh hash context. File descriptors opened for a job are closed on every path. Stdin is never closed by a job.
- The reader passes byte chunks to `update`; the formatter receives only digest bytes and a borrowed operand label. Convert digest to lowercase hex in one shared function.
- A bounded buffer handles stdin and files. `-s` uses its argument bytes directly. Length calculations and total bit counts use types that preserve the algorithm's defined modulo behavior.

## Execution flow

```mermaid
flowchart TD
    A[Start] --> B{Command present?}
    B -- No --> U[Print usage]
    B -- Yes --> C{Known command?}
    C -- No --> E[Print command error]
    C -- Yes --> D[Scan arguments left to right]
    D --> F{Next token}
    F -- -q / -r --> G[Update format state] --> D
    F -- -p --> H[Echo and hash stdin] --> D
    F -- -s --> I[Consume next argument and hash string] --> D
    F -- filename or after first file --> J[Open, stream and hash file] --> D
    F -- End with no input jobs --> K[Stream and hash stdin]
    F -- End after jobs --> L[Return status]
    H --> M[Finalize digest and format output]
    I --> M
    J --> M
    K --> M
    M --> D
```

For each job: initialize context, read bytes (or the string), update the context, apply algorithm padding and finalize, then format once. `-p` keeps one pending byte while streaming normal-mode echo so it can omit a final LF from the displayed `("text")=` form while still hashing the exact original bytes. Quiet mode echoes stdin unchanged. MD5 and SHA-256 each process 64-byte blocks, but have different message word byte order, constants, rounds, and final digest byte order. Keep those transforms separate. Padding must append `0x80`, zeros, and the original message bit length; test the one-block/two-block transition at 55, 56, 63, and 64 bytes.

## Error flow

The parser rejects an incomplete `-s` before reading past `argv`. A failed file job writes a diagnostic to stderr and continues to later operands; return a nonzero aggregate status. A read or write failure stops the affected operation and returns nonzero. Check short writes by looping until all intended bytes are written or an error occurs. The command dispatcher itself does not open files or consume stdin.

## Verification

Run `make`, then `python3 -m unittest discover -s tests -v`. The tests compare digest content to Python's independent `hashlib` and check representative CLI formatting and error cases. Review implementation decisions with peers, as the subject's AI instructions require the learner to understand and defend the design.

AI assistance was used to draft the specification, architecture, implementation, and tests. Review and understand the code before the defense, and disclose that assistance as the subject requests.
