#include "ft_ssl.h"

static const uint32_t g_k[64] = {
	/* The 64 fixed round constants specified by SHA-256. */
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint32_t rotate_right(uint32_t value, unsigned int amount)
{
	/* SHA-256 uses both rotations and logical right shifts in its sigma functions. */
	return (value >> amount) | (value << (32 - amount));
}

static uint32_t load_be32(const unsigned char *p)
{
	/* SHA-256 reads each message word in big-endian order. */
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
		| ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(unsigned char *p, uint32_t value)
{
	p[0] = (unsigned char)(value >> 24);
	p[1] = (unsigned char)(value >> 16);
	p[2] = (unsigned char)(value >> 8);
	p[3] = (unsigned char)value;
}

static void transform(t_sha256_ctx *ctx, const unsigned char block[64])
{
	uint32_t w[64], a,b,c,d,e,f,g,h,s0,s1,ch,maj,t1,t2;
	unsigned int i;
	/* Load the first 16 words, then expand them into the 64-word schedule. */
	for (i = 0; i < 16; i++) w[i] = load_be32(block + 4 * i);
	for (i = 16; i < 64; i++) {
		s0 = rotate_right(w[i-15], 7) ^ rotate_right(w[i-15], 18) ^ (w[i-15] >> 3);
		s1 = rotate_right(w[i-2], 17) ^ rotate_right(w[i-2], 19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
	e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];
	/* Each round combines choose/majority functions, rotations and one word. */
	for (i = 0; i < 64; i++) {
		s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
		ch = (e & f) ^ (~e & g);
		t1 = h + s1 + ch + g_k[i] + w[i];
		s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
		maj = (a & b) ^ (a & c) ^ (b & c);
		t2 = s0 + maj;
		h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
	}
	/* Feed-forward: add the working words back into the chaining state. */
	ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
	ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

void sha256_init(void *context)
{
	t_sha256_ctx *ctx = (t_sha256_ctx *)context;
	/* Initial chaining values defined by SHA-256. */
	static const uint32_t initial[8] = {
		0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
		0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
	};
	for (unsigned int i = 0; i < 8; i++) ctx->state[i] = initial[i];
	ctx->total_bytes = 0;
	ctx->block_len = 0;
}

void sha256_update(void *context, const unsigned char *data, size_t len)
{
	t_sha256_ctx *ctx = (t_sha256_ctx *)context;
	size_t take;
	/* Keep incomplete blocks between calls; the input source may chunk anywhere. */
	ctx->total_bytes += len;
	while (len) {
		take = 64 - ctx->block_len;
		if (take > len) take = len;
		for (size_t i = 0; i < take; i++) ctx->block[ctx->block_len + i] = data[i];
		ctx->block_len += take;
		data += take;
		len -= take;
		if (ctx->block_len == 64) {
			transform(ctx, ctx->block);
			ctx->block_len = 0;
		}
	}
}

void sha256_final(void *context, unsigned char *digest)
{
	t_sha256_ctx *ctx = (t_sha256_ctx *)context;
	uint64_t bit_length = ctx->total_bytes * 8;
	unsigned int i;
	/* Pad to 56 bytes, then append the original length in big-endian order. */
	ctx->block[ctx->block_len++] = 0x80;
	if (ctx->block_len > 56) {
		while (ctx->block_len < 64) ctx->block[ctx->block_len++] = 0;
		transform(ctx, ctx->block);
		ctx->block_len = 0;
	}
	while (ctx->block_len < 56) ctx->block[ctx->block_len++] = 0;
	for (i = 0; i < 8; i++) ctx->block[ctx->block_len++] = (unsigned char)(bit_length >> (56 - 8 * i));
	transform(ctx, ctx->block);
	/* Serialize eight state words into the 32-byte big-endian digest. */
	for (i = 0; i < 8; i++) store_be32(digest + 4 * i, ctx->state[i]);
}
