# How `ft_ssl` works

This guide explains the mandatory implementation in this repository: command dispatch, input processing, and the MD5 and SHA-256 algorithms. The hash implementations are in [`src/md5.c`](../src/md5.c) and [`src/sha256.c`](../src/sha256.c); shared command handling is in [`src/cli.c`](../src/cli.c).

## Program flow

1. `main.c` looks up the first argument (`md5` or `sha256`) in a command table. Each entry points to a command function, so adding a hash command means registering a new entry rather than adding another nested branch.
2. `hash_commands.c` associates a command with its display name, context size, digest length, and three operations: initialize, update with bytes, and finalize.
3. `cli.c` scans the remaining arguments from left to right. `-q` and `-r` update formatting options. `-p` reads stdin and echoes it while hashing. `-s` hashes the next argument. A filename is opened and read in chunks. If there are no data operands, stdin is hashed once.
4. Each data input gets a new hash context. The command layer passes bytes into `update` and does not need to know how either algorithm processes blocks.
5. `final` pads the last block and writes raw digest bytes. The formatter turns those bytes into lowercase hexadecimal and adds the command-specific label.

The read buffer is 4096 bytes. It bounds memory use for stdin and files: a file can be much larger than memory because the hash context only keeps the current 64-byte block and running state. A string argument is passed directly to the hash routine; command-line arguments cannot contain an embedded NUL byte.

## Shared hash interface

`t_hash_spec` in `include/ft_ssl.h` describes a hash algorithm without exposing its internal state to the CLI:

- `context_size` tells the CLI how many bytes to allocate for one operation.
- `init` sets the algorithm's initial state.
- `update` accepts any number of bytes, including chunks that do not align to a block boundary.
- `final` pads the message and writes 16 bytes for MD5 or 32 bytes for SHA-256.

Both update functions maintain a byte count and fill a 64-byte block. When a block fills, the algorithm's compression transform mixes it into its state. This lets the CLI use the same input path for both algorithms.

## Common padding and integer behavior

Both algorithms process 512-bit (64-byte) blocks and append a 64-bit representation of the original message length in bits. Finalization works as follows:

1. Save the original bit length (`total_bytes * 8`) before adding padding.
2. Append one `0x80` byte. In binary, this is the required `1` bit followed by seven zero bits.
3. Append zero bytes until the block has 56 bytes. The last eight bytes are reserved for the original length.
4. If `0x80` left more than 56 bytes in the current block, zero-fill and compress that block first, then use a second block for the length.
5. Store the length using the algorithm's byte order and compress the final block.

This is why lengths around 56 bytes need special attention: a 56-byte message needs an extra block for the `0x80` byte and length, while a 55-byte message can fit all padding in one block. Unsigned 32-bit additions in the transforms wrap modulo 2^32; that wraparound is part of each algorithm. The byte count is kept in an unsigned 64-bit integer, and the encoded bit length is the low 64 bits.

## MD5 (`src/md5.c`)

MD5 produces a 128-bit (16-byte) digest. Its four state words are initialized to:

```text
A = 0x67452301   B = 0xefcdab89
C = 0x98badcfe   D = 0x10325476
```

### 1. Read a block

`load_le32` loads each group of four bytes in little-endian order. One 64-byte block becomes sixteen 32-bit message words `M[0..15]`. Little-endian means the first byte is the least significant byte of its word.

### 2. Run 64 steps

The transform starts working words `a`, `b`, `c`, and `d` from the current state. It uses a fixed table `K[0..63]` and a fixed rotation schedule `shifts[0..63]`. The table values are part of MD5's definition; conventionally they are derived from the fractional parts of `abs(sin(i + 1)) * 2^32`.

Each step selects a nonlinear Boolean function `F` and message-word index `g`. For step `i`:

| Steps | Boolean function `F` | Message index `g` |
| --- | --- | --- |
| 0–15 | `(b & c) | (~b & d)` (choose bits from `c` or `d`) | `i` |
| 16–31 | `(d & b) | (~d & c)` | `(5i + 1) mod 16` |
| 32–47 | `b ^ c ^ d` | `(3i + 5) mod 16` |
| 48–63 | `c ^ (b | ~d)` | `(7i) mod 16` |

C uses `|` for bitwise OR and `^` for bitwise XOR. Each step then computes:

```text
temp = d
d = c
c = b
b = b + rotate_left(a + F + K[i] + M[g], shifts[i])
a = temp
```

Every value is `uint32_t`, so additions wrap at 32 bits. Rotating moves the high bits shifted off the left side back into the low side; it is not the same as a plain shift.

### 3. Fold the block into the state

After 64 steps, add `a`, `b`, `c`, and `d` back into the four state words. This operation is called feed-forward. The next input block starts from that updated state.

### 4. Produce the digest

After padding and the final transform, `store_le32` serializes A, B, C, and D in little-endian byte order. Those 16 bytes are the raw digest; the shared CLI formatter prints each byte as two lowercase hexadecimal digits.

## SHA-256 (`src/sha256.c`)

SHA-256 produces a 256-bit (32-byte) digest. It uses eight 32-bit state words, initialized to the first 32 bits of the fractional parts of the square roots of the first eight primes. Its 64 round constants in `g_k` are the first 32 bits of the fractional parts of the cube roots of the first 64 primes.

### 1. Read a block and expand its schedule

`load_be32` loads each four-byte message word in big-endian order: the first byte is the most significant. The first sixteen schedule words `W[0..15]` come directly from the block. The transform derives `W[16..63]` using:

```text
small_sigma0(x) = ROTR7(x) XOR ROTR18(x) XOR SHR3(x)
small_sigma1(x) = ROTR17(x) XOR ROTR19(x) XOR SHR10(x)
W[i] = W[i-16] + small_sigma0(W[i-15]) + W[i-7] + small_sigma1(W[i-2])
```

`ROTR` rotates bits right; `SHR` shifts right and inserts zero bits. The schedule mixes the original 16 words across all 64 rounds.

### 2. Run 64 rounds

The working words `a` through `h` begin as a copy of the current eight-word state. Each round computes:

```text
big_sigma1(e) = ROTR6(e) XOR ROTR11(e) XOR ROTR25(e)
choose(e,f,g) = (e & f) XOR (~e & g)
T1 = h + big_sigma1(e) + choose(e,f,g) + K[i] + W[i]

big_sigma0(a) = ROTR2(a) XOR ROTR13(a) XOR ROTR22(a)
majority(a,b,c) = (a & b) XOR (a & c) XOR (b & c)
T2 = big_sigma0(a) + majority(a,b,c)
```

`choose` selects each output bit from `f` or `g`, according to the corresponding bit in `e`. `majority` returns the bit value held by at least two of its three inputs. The eight words then shift as follows:

```text
h = g;  g = f;  f = e;  e = d + T1
d = c;  c = b;  b = a;  a = T1 + T2
```

All additions wrap modulo 2^32. The rotation and Boolean functions spread input differences through the working state over the 64 rounds.

### 3. Fold the block into the state and produce the digest

After the rounds, add working words `a` through `h` back into the eight state words. Padding uses the same `0x80` and zero-fill pattern as MD5, but `sha256_final` encodes the original bit length in big-endian order. Finally, `store_be32` serializes each state word in big-endian order to form the 32-byte digest.

## How the two implementations differ

| Detail | MD5 | SHA-256 |
| --- | --- | --- |
| State size | Four 32-bit words | Eight 32-bit words |
| Digest size | 16 bytes / 128 bits | 32 bytes / 256 bits |
| Block size | 64 bytes | 64 bytes |
| Input word order | Little-endian | Big-endian |
| Steps per block | 64 | 64 |
| Message schedule | Selects among 16 words by round formula | Expands to 64 words |
| Length and digest serialization | Little-endian | Big-endian |

The same `init`/`update`/`final` interface hides these differences from the CLI. MD5 is retained because the assignment requires it; it is no longer considered collision resistant for security-sensitive uses.
