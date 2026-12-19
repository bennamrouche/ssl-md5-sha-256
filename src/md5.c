#include "ft_ssl.h"

static uint32_t rotate_left(uint32_t value, uint32_t amount)
{
	/* Rotate, rather than shift: bits leaving the high end re-enter at low end. */
	return (value << amount) | (value >> (32 - amount));
}

static uint32_t load_le32(const unsigned char *p)
{
	/* MD5 interprets each 4-byte message word in little-endian order. */
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
		| ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_le32(unsigned char *p, uint32_t value)
{
	p[0] = (unsigned char)value;
	p[1] = (unsigned char)(value >> 8);
	p[2] = (unsigned char)(value >> 16);
	p[3] = (unsigned char)(value >> 24);
}

static void transform(t_md5_ctx *ctx, const unsigned char block[64])
{
	/* K and shifts are the fixed constants and rotation schedule from MD5. */
	static const uint32_t k[64] = {
		0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
		0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
		0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
		0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
		0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
		0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
		0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
		0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
	};
	static const uint32_t shifts[64] = {
		7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
		5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
		4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
		6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
	};
	uint32_t words[16], a = ctx->state[0], b = ctx->state[1];
	uint32_t c = ctx->state[2], d = ctx->state[3], f, g, temp;
	unsigned int i;

	/* Turn the 512-bit block into sixteen 32-bit words. */
	for (i = 0; i < 16; i++)
		words[i] = load_le32(block + 4 * i);
	/* Four rounds use different Boolean functions and word-index schedules. */
	for (i = 0; i < 64; i++) {
		if (i < 16) { f = (b & c) | (~b & d); g = i; }
		else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
		else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
		else { f = c ^ (b | ~d); g = (7 * i) % 16; }
		/* One MD5 step rotates the four working words and updates b. */
		temp = d;
		d = c;
		c = b;
		b += rotate_left(a + f + k[i] + words[g], shifts[i]);
		a = temp;
	}
	/* Feed the completed block back into the persistent chaining state. */
	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
}

void md5_init(void *context)
{
	t_md5_ctx *ctx = (t_md5_ctx *)context;
	/* Initial chaining values defined by MD5. */
	ctx->state[0] = 0x67452301;
	ctx->state[1] = 0xefcdab89;
	ctx->state[2] = 0x98badcfe;
	ctx->state[3] = 0x10325476;
	ctx->total_bytes = 0;
	ctx->block_len = 0;
}

void md5_update(void *context, const unsigned char *data, size_t len)
{
	t_md5_ctx *ctx = (t_md5_ctx *)context;
	size_t take;
	/* Preserve partial blocks; transform only when all 64 bytes are present. */
	ctx->total_bytes += len;
	while (len) {
		take = 64 - ctx->block_len;
		if (take > len) take = len;
		for (size_t i = 0; i < take; i++)
			ctx->block[ctx->block_len + i] = data[i];
		ctx->block_len += take;
		data += take;
		len -= take;
		if (ctx->block_len == 64) {
			transform(ctx, ctx->block);
			ctx->block_len = 0;
		}
	}
}

void md5_final(void *context, unsigned char *digest)
{
	t_md5_ctx *ctx = (t_md5_ctx *)context;
	uint64_t bit_length = ctx->total_bytes * 8;
	unsigned int i;
	unsigned char length_bytes[8];
	/* MD5 appends its original message length as a little-endian bit count. */
	for (i = 0; i < 8; i++) length_bytes[i] = (unsigned char)(bit_length >> (8 * i));
	ctx->block[ctx->block_len++] = 0x80;
	if (ctx->block_len > 56) {
		while (ctx->block_len < 64) ctx->block[ctx->block_len++] = 0;
		transform(ctx, ctx->block);
		ctx->block_len = 0;
	}
	while (ctx->block_len < 56) ctx->block[ctx->block_len++] = 0;
	for (i = 0; i < 8; i++) ctx->block[ctx->block_len++] = length_bytes[i];
	transform(ctx, ctx->block);
	/* Serialize the four state words into the 16-byte little-endian digest. */
	for (i = 0; i < 4; i++) store_le32(digest + 4 * i, ctx->state[i]);
}
