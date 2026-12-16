/* WCPATCH1, little endian. Usage: wcp_patch ORIGINAL PATCH NEW_STAGING_FILE
 * The caller must supply a trusted patch and a private staging directory.
 * SHA-1 checks compatibility and reconstruction, not publisher identity.
 * Never replace a path. Only exit 0 permits the installer to use the result.
 */
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define MAX_SIZE (16u * 1024u * 1024u)
#define MAX_RECORDS 65536u
#define LITERAL 0xffffffffu
#define ZERO    0xfffffffeu

enum {
    OK = 0, USAGE = 1, OPEN_INPUT = 2, BAD_HEADER = 3, WRONG_STOCK = 4,
    CREATE_FAILED = 5, BAD_RECORD = 6, IO_FAILED = 7, WRONG_RESULT = 8,
    CLEANUP_FAILED = 9
};

static uint8_t buf[4096];

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int read_exact(int fd, uint8_t *p, size_t left)
{
    while (left) {
        ssize_t n = read(fd, p, left);
        if (n <= 0 || (size_t)n > left)
            return 0;
        p += n;
        left -= (size_t)n;
    }
    return 1;
}

static int at_eof(int fd)
{
    uint8_t byte;
    return read(fd, &byte, 1) == 0;
}

static int write_buf(int fd, size_t size)
{
    size_t pos = 0;
    while (pos < size) {
        ssize_t n = write(fd, buf + pos, size - pos);
        if (n <= 0 || (size_t)n > size - pos)
            return 0;
        pos += (size_t)n;
    }
    return 1;
}

static uint32_t rol(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static void put_be32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

/* Same SHA-1 compression as wcp_wifi_cfg_core.c, isolated from the Wi-Fi binary. */
static void sha1_block(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[80];
    for (unsigned i = 0; i < 16; ++i, p += 4)
        w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    for (unsigned i = 16; i < 80; ++i)
        w[i] = rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (unsigned i = 0; i < 80; ++i) {
        uint32_t fk;
        if (i < 20)
            fk = ((b & c) | (~b & d)) + 0x5a827999u;
        else if (i < 40)
            fk = (b ^ c ^ d) + 0x6ed9eba1u;
        else if (i < 60)
            fk = ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdcu;
        else
            fk = (b ^ c ^ d) + 0xca62c1d6u;
        uint32_t t = rol(a, 5) + fk + e + w[i];
        e = d;
        d = c;
        c = rol(b, 30);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

/* Reads exactly size bytes from the current position, requires immediate EOF. */
static int verify_file(int fd, uint32_t size, const uint8_t *expected)
{
    uint32_t h[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
    uint32_t left = size;
    while (left >= 64u) {
        uint32_t n = left < sizeof(buf) ? left & ~63u : sizeof(buf);
        if (!read_exact(fd, buf, n))
            return 0;
        for (uint32_t i = 0; i < n; i += 64u)
            sha1_block(h, buf + i);
        left -= n;
    }
    if (!read_exact(fd, buf, left) || !at_eof(fd))
        return 0;
    uint32_t pad_end = left < 56u ? 64u : 128u;
    memset(buf + left, 0, pad_end - left);
    buf[left] = 0x80;
    /* MAX_SIZE keeps the bit count below 2^32. */
    put_be32(buf + pad_end - 4u, size * 8u);
    sha1_block(h, buf);
    if (pad_end == 128u)
        sha1_block(h, buf + 64u);
    for (unsigned i = 0; i < 5; ++i)
        put_be32(buf + i * 4u, h[i]);
    return memcmp(buf, expected, 20) == 0;
}

/* Records append sequentially. Only source offsets may seek, never the output. */
static int assemble(int src, int patch, int out, uint32_t size, uint32_t remaining,
                    uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        uint8_t rec[8];
        if (!read_exact(patch, rec, sizeof(rec)))
            return BAD_RECORD;
        uint32_t tag = le32(rec);
        uint32_t len = le32(rec + 4);
        if (len == 0 || len > remaining)
            return BAD_RECORD;
        remaining -= len;
        if (tag == ZERO) {
            memset(buf, 0, sizeof(buf));
        } else if (tag != LITERAL) {
            if (tag > size || len > size - tag)
                return BAD_RECORD;
            if (lseek(src, (off_t)tag, SEEK_SET) != (off_t)tag)
                return IO_FAILED;
        }
        while (len) {
            size_t n = len < sizeof(buf) ? len : sizeof(buf);
            if (tag != ZERO && !read_exact(tag == LITERAL ? patch : src, buf, n))
                return tag == LITERAL ? BAD_RECORD : IO_FAILED;
            if (!write_buf(out, n))
                return IO_FAILED;
            len -= n;
        }
    }
    return remaining == 0 && at_eof(patch) ? OK : BAD_RECORD;
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return USAGE;
    int src = open(argv[1], O_RDONLY);
    int patch = open(argv[2], O_RDONLY);
    int out = -1, rc = OPEN_INPUT;
    uint8_t header[60];
    if (src < 0 || patch < 0)
        goto done;
    rc = BAD_HEADER;
    if (!read_exact(patch, header, sizeof(header)) || memcmp(header, "WCPATCH1", 8))
        goto done;
    uint32_t size = le32(header + 8);
    uint32_t result = le32(header + 12);
    uint32_t count = le32(header + 16);
    if (!size || size > MAX_SIZE || !result || result > MAX_SIZE ||
        !count || count > MAX_RECORDS || count > result)
        goto done;
    rc = WRONG_STOCK;
    if (!verify_file(src, size, header + 20))
        goto done;

    rc = CREATE_FAILED;
    out = open(argv[3], O_RDWR | O_CREAT | O_EXCL, 0600);
    if (out < 0)
        goto done;
    rc = assemble(src, patch, out, size, result, count);
    if (rc == OK && (fsync(out) != 0 || lseek(out, 0, SEEK_SET) != 0))
        rc = IO_FAILED;
    if (rc == OK && !verify_file(out, result, header + 40))
        rc = WRONG_RESULT;

done:
    if (src >= 0 && close(src) != 0 && rc == OK)
        rc = IO_FAILED;
    if (patch >= 0 && close(patch) != 0 && rc == OK)
        rc = IO_FAILED;
    if (out >= 0) {
        if (close(out) != 0 && rc == OK)
            rc = IO_FAILED;
        if (rc != OK && unlink(argv[3]) != 0)
            rc = CLEANUP_FAILED;
    }
    return rc;
}
