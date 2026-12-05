/* SPDX-License-Identifier: GPL-2.0-only */

#include "blake3_core.h"

#include <string.h>

static const uint32_t iv[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};

/* The message word order of the final round; applied between rounds. */
static const unsigned permute_order[16] = {2, 6, 3, 10, 7, 0, 4, 13,
                                           1, 11, 12, 5, 9, 14, 15, 8};

static uint32_t rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static void g(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d,
              uint32_t mx, uint32_t my)
{
    *a = *a + *b + mx;
    *d = rotr(*d ^ *a, 16);
    *c = *c + *d;
    *b = rotr(*b ^ *c, 12);
    *a = *a + *b + my;
    *d = rotr(*d ^ *a, 8);
    *c = *c + *d;
    *b = rotr(*b ^ *c, 7);
}

static void round_function(uint32_t v[16], const uint32_t m[16])
{
    g(&v[0], &v[4], &v[8], &v[12], m[0], m[1]);
    g(&v[1], &v[5], &v[9], &v[13], m[2], m[3]);
    g(&v[2], &v[6], &v[10], &v[14], m[4], m[5]);
    g(&v[3], &v[7], &v[11], &v[15], m[6], m[7]);
    g(&v[0], &v[5], &v[10], &v[15], m[8], m[9]);
    g(&v[1], &v[6], &v[11], &v[12], m[10], m[11]);
    g(&v[2], &v[7], &v[8], &v[13], m[12], m[13]);
    g(&v[3], &v[4], &v[9], &v[14], m[14], m[15]);
}

static void permute(uint32_t m[16])
{
    uint32_t copy[16];
    unsigned i;
    memcpy(copy, m, sizeof copy);
    for (i = 0; i < 16; ++i)
        m[i] = copy[permute_order[i]];
}

static void compress(const uint32_t cv[8], const uint32_t block[16],
                     uint64_t counter, uint32_t block_len, uint32_t flags,
                     uint32_t out[16])
{
    uint32_t v[16];
    uint32_t m[16];
    unsigned r;
    unsigned i;

    memcpy(m, block, sizeof m);
    memcpy(v, cv, 8 * sizeof(uint32_t));
    memcpy(v + 8, iv, 4 * sizeof(uint32_t));
    v[12] = (uint32_t)counter;
    v[13] = (uint32_t)(counter >> 32);
    v[14] = block_len;
    v[15] = flags;

    for (r = 0; r < 7; ++r)
    {
        round_function(v, m);
        if (r != 6)
            permute(m);
    }

    for (i = 0; i < 8; ++i)
    {
        out[i] = v[i] ^ v[i + 8];
        out[i + 8] = v[i + 8] ^ cv[i];
    }
}

typedef struct b3_node
{
    uint32_t input_cv[8];
    uint32_t block[16];
    uint64_t counter;
    uint32_t block_length;
    uint32_t flags;
} b3_node;

static void chaining_value(const b3_node *n, uint32_t cv[8])
{
    uint32_t out[16];
    compress(n->input_cv, n->block, n->counter, n->block_length, n->flags,
             out);
    memcpy(cv, out, 8 * sizeof(uint32_t));
}

static void root_digest(const b3_node *n, uint8_t out[B3_DIGEST_LEN])
{
    uint32_t words[16];
    unsigned i;
    compress(n->input_cv, n->block, 0, n->block_length,
             n->flags | B3_FLAG_ROOT, words);
    for (i = 0; i < 8; ++i)
    {
        out[4 * i + 0] = (uint8_t)words[i];
        out[4 * i + 1] = (uint8_t)(words[i] >> 8);
        out[4 * i + 2] = (uint8_t)(words[i] >> 16);
        out[4 * i + 3] = (uint8_t)(words[i] >> 24);
    }
}

static void parent_node(const uint32_t left[8], const uint32_t right[8],
                        const uint32_t key_cv[8], uint32_t flags, b3_node *n)
{
    memset(n, 0, sizeof *n);
    memcpy(n->input_cv, key_cv, sizeof n->input_cv);
    memcpy(n->block, left, 8 * sizeof(uint32_t));
    memcpy(n->block + 8, right, 8 * sizeof(uint32_t));
    n->block_length = B3_BLOCK_LEN;
    n->flags = B3_FLAG_PARENT | flags;
}

static void parent_cv(const uint32_t left[8], const uint32_t right[8],
                      const uint32_t key_cv[8], uint32_t flags, uint32_t cv[8])
{
    b3_node n;
    parent_node(left, right, key_cv, flags, &n);
    chaining_value(&n, cv);
}

static void block_from_bytes(const uint8_t *bytes, uint32_t block[16])
{
    unsigned i;
    for (i = 0; i < 16; ++i)
        block[i] = (uint32_t)bytes[4 * i] |
                   (uint32_t)bytes[4 * i + 1] << 8 |
                   (uint32_t)bytes[4 * i + 2] << 16 |
                   (uint32_t)bytes[4 * i + 3] << 24;
}

static uint32_t start_flag(const b3_chunk *c)
{
    return (c->blocks_compressed == 0 ? B3_FLAG_CHUNK_START : 0u) |
           c->base_flags;
}

static void chunk_compress_block(b3_chunk *c)
{
    b3_node n;
    uint32_t block[16];

    block_from_bytes(c->buf, block);
    memset(&n, 0, sizeof n);
    memcpy(n.input_cv, c->cv, sizeof n.input_cv);
    memcpy(n.block, block, sizeof n.block);
    n.counter = c->counter;
    n.block_length = B3_BLOCK_LEN;
    n.flags = start_flag(c);
    chaining_value(&n, c->cv);
    ++c->blocks_compressed;
    memset(c->buf, 0, sizeof c->buf);
    c->buf_len = 0;
}

static size_t chunk_len(const b3_chunk *c)
{
    return B3_BLOCK_LEN * c->blocks_compressed + c->buf_len;
}

static void chunk_update(b3_chunk *c, const uint8_t *input, size_t input_len)
{
    if (c->buf_len > 0)
    {
        size_t space = B3_BLOCK_LEN - c->buf_len;
        size_t take = input_len < space ? input_len : space;
        memcpy(c->buf + c->buf_len, input, take);
        c->buf_len += take;
        input += take;
        input_len -= take;
        /* A block is only compressed once input follows it: a block that ends
         * the chunk must stay buffered so it can carry chunk_end. */
        if (input_len > 0)
            chunk_compress_block(c);
    }

    /* Leave the last 1..block_len bytes buffered: the chunk's final block is
     * only compressed with chunk_end set, at finalisation. */
    while (input_len > B3_BLOCK_LEN)
    {
        memcpy(c->buf, input, B3_BLOCK_LEN);
        chunk_compress_block(c);
        input += B3_BLOCK_LEN;
        input_len -= B3_BLOCK_LEN;
    }
    if (input_len > 0)
    {
        memcpy(c->buf, input, input_len);
        c->buf_len = input_len;
    }
}

static void chunk_final_node(const b3_chunk *c, b3_node *n)
{
    uint8_t padded[B3_BLOCK_LEN];
    uint32_t block[16];

    memset(padded, 0, sizeof padded);
    memcpy(padded, c->buf, c->buf_len);
    block_from_bytes(padded, block);
    memset(n, 0, sizeof *n);
    memcpy(n->input_cv, c->cv, sizeof n->input_cv);
    memcpy(n->block, block, sizeof n->block);
    n->counter = c->counter;
    n->block_length = (uint32_t)c->buf_len;
    n->flags = start_flag(c) | B3_FLAG_CHUNK_END;
}

static void chunk_init(b3_chunk *c, const uint32_t key_cv[8], uint32_t flags,
                       uint64_t counter)
{
    memset(c, 0, sizeof *c);
    memcpy(c->cv, key_cv, sizeof c->cv);
    c->counter = counter;
    c->base_flags = flags;
}

static void push_chunk_cv(b3_hasher *h, uint32_t cv[8],
                          uint64_t total_chunks)
{
    /* Merge the completed chunk CVs whose subtree is now complete, then push. */
    while ((total_chunks & 1u) == 0)
    {
        --h->stack_len;
        parent_cv(h->stack[h->stack_len], cv, h->key_cv, h->base_flags, cv);
        total_chunks >>= 1;
    }
    memcpy(h->stack[h->stack_len], cv, sizeof h->stack[0]);
    ++h->stack_len;
}

void b3_init(b3_hasher *h, const uint8_t *key)
{
    (void)key;
    memset(h, 0, sizeof *h);
    memcpy(h->key_cv, iv, sizeof h->key_cv);
    h->base_flags = 0;
    chunk_init(&h->chunk, h->key_cv, h->base_flags, 0);
}

void b3_init_keyed(b3_hasher *h, const uint8_t key[32])
{
    unsigned i;
    memset(h, 0, sizeof *h);
    for (i = 0; i < 8; ++i)
        h->key_cv[i] = (uint32_t)key[4 * i] |
                       (uint32_t)key[4 * i + 1] << 8 |
                       (uint32_t)key[4 * i + 2] << 16 |
                       (uint32_t)key[4 * i + 3] << 24;
    h->base_flags = B3_FLAG_KEYED_HASH;
    chunk_init(&h->chunk, h->key_cv, h->base_flags, 0);
}

void b3_update(b3_hasher *h, const uint8_t *input, size_t input_len)
{
    while (input_len > 0)
    {
        if (chunk_len(&h->chunk) == B3_CHUNK_LEN)
        {
            b3_node n;
            uint32_t cv[8];
            const uint64_t total = h->chunk.counter + 1;
            chunk_final_node(&h->chunk, &n);
            chaining_value(&n, cv);
            push_chunk_cv(h, cv, total);
            chunk_init(&h->chunk, h->key_cv, h->base_flags, total);
        }
        {
            size_t take = B3_CHUNK_LEN - chunk_len(&h->chunk);
            if (take > input_len)
                take = input_len;
            chunk_update(&h->chunk, input, take);
            input += take;
            input_len -= take;
        }
    }
}

void b3_final(const b3_hasher *h, uint8_t out[B3_DIGEST_LEN])
{
    b3_node n;
    size_t remaining;

    chunk_final_node(&h->chunk, &n);
    for (remaining = h->stack_len; remaining > 0; --remaining)
    {
        uint32_t cv[8];
        b3_node parent;
        chaining_value(&n, cv);
        parent_node(h->stack[remaining - 1], cv, h->key_cv, h->base_flags,
                    &parent);
        n = parent;
    }
    root_digest(&n, out);
}
