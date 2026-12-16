#include <stdint.h>

#if defined(__arm__) && !defined(WCP_HOST_TEST)

static uint32_t u32_divrem(uint32_t num, uint32_t den, uint32_t *rem_out)
{
    uint32_t q = 0u;
    uint32_t r = 0u;
    if (den == 0u) {
        if (rem_out)
            *rem_out = 0u;
        return 0u;
    }
    for (int i = 31; i >= 0; --i) {
        r = (r << 1) | ((num >> (unsigned)i) & 1u);
        if (r >= den) {
            r -= den;
            q |= (1u << (unsigned)i);
        }
    }
    if (rem_out)
        *rem_out = r;
    return q;
}

static uint64_t u64_divrem(uint64_t num, uint64_t den, uint64_t *rem_out)
{
    uint64_t q = 0u;
    uint64_t r = 0u;
    if (den == 0u) {
        if (rem_out)
            *rem_out = 0u;
        return 0u;
    }
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((num >> (unsigned)i) & 1ULL);
        if (r >= den) {
            r -= den;
            q |= (1ULL << (unsigned)i);
        }
    }
    if (rem_out)
        *rem_out = r;
    return q;
}

__attribute__((visibility("hidden"))) int abs(int x)
{
    return x < 0 ? -x : x;
}

__attribute__((visibility("hidden"))) unsigned __aeabi_uidiv(unsigned num, unsigned den)
{
    return u32_divrem(num, den, (uint32_t *)0);
}

__attribute__((visibility("hidden"))) int __aeabi_idiv(int num, int den)
{
    uint32_t un = (num < 0) ? (0u - (uint32_t)num) : (uint32_t)num;
    uint32_t ud = (den < 0) ? (0u - (uint32_t)den) : (uint32_t)den;
    uint32_t uq = u32_divrem(un, ud, (uint32_t *)0);
    int neg = ((num < 0) ^ (den < 0));
    return neg ? (int)(0u - uq) : (int)uq;
}

__attribute__((used, visibility("hidden"))) uint64_t wcp_uidivmod_pair(uint32_t num, uint32_t den)
{
    uint32_t rem = 0u;
    uint32_t q = u32_divrem(num, den, &rem);
    return (uint64_t)q | ((uint64_t)rem << 32);
}

__attribute__((used, visibility("hidden"))) uint64_t wcp_idivmod_pair(int32_t num, int32_t den)
{
    uint32_t un = (num < 0) ? (0u - (uint32_t)num) : (uint32_t)num;
    uint32_t ud = (den < 0) ? (0u - (uint32_t)den) : (uint32_t)den;
    uint32_t ur = 0u;
    uint32_t uq = u32_divrem(un, ud, &ur);
    uint32_t sq = ((num < 0) ^ (den < 0)) ? (0u - uq) : uq;
    uint32_t sr = (num < 0) ? (0u - ur) : ur;
    return (uint64_t)sq | ((uint64_t)sr << 32);
}

/* RTABI requires __aeabi_uidivmod / __aeabi_idivmod to return quot in r0 and rem in r1.
 * On little-endian ARM AAPCS, returning a uint64_t puts bits[31:0] in r0 and bits[63:32] in r1. */
__attribute__((visibility("hidden"))) uint64_t __aeabi_uidivmod(uint32_t num, uint32_t den)
{
    return wcp_uidivmod_pair(num, den);
}

__attribute__((visibility("hidden"))) uint64_t __aeabi_idivmod(int32_t num, int32_t den)
{
    return wcp_idivmod_pair(num, den);
}

struct u64_divmod_res {
    uint64_t quot;
    uint64_t rem;
};

__attribute__((used, visibility("hidden"))) void wcp_uldivmod_helper(uint64_t num, uint64_t den,
                                                                      struct u64_divmod_res *out)
{
    out->quot = u64_divrem(num, den, &out->rem);
}

__attribute__((used, visibility("hidden"))) void wcp_ldivmod_helper(int64_t num, int64_t den,
                                                                     struct u64_divmod_res *out)
{
    uint64_t un = (num < 0) ? (0ULL - (uint64_t)num) : (uint64_t)num;
    uint64_t ud = (den < 0) ? (0ULL - (uint64_t)den) : (uint64_t)den;
    uint64_t ur = 0ULL;
    uint64_t uq = u64_divrem(un, ud, &ur);
    out->quot = ((num < 0) ^ (den < 0)) ? (0ULL - uq) : uq;
    out->rem = (num < 0) ? (0ULL - ur) : ur;
}

/* RTABI requires __aeabi_uldivmod / __aeabi_ldivmod to return quot in r0:r1 and rem in r2:r3. */
__attribute__((naked, visibility("hidden"))) void __aeabi_uldivmod(void)
{
    __asm__ volatile(
        "push {lr}\n"
        "sub sp, sp, #28\n"
        "add ip, sp, #8\n"
        "str ip, [sp, #0]\n"
        "bl wcp_uldivmod_helper\n"
        "ldr r0, [sp, #8]\n"
        "ldr r1, [sp, #12]\n"
        "ldr r2, [sp, #16]\n"
        "ldr r3, [sp, #20]\n"
        "add sp, sp, #28\n"
        "pop {pc}\n"
    );
}

__attribute__((naked, visibility("hidden"))) void __aeabi_ldivmod(void)
{
    __asm__ volatile(
        "push {lr}\n"
        "sub sp, sp, #28\n"
        "add ip, sp, #8\n"
        "str ip, [sp, #0]\n"
        "bl wcp_ldivmod_helper\n"
        "ldr r0, [sp, #8]\n"
        "ldr r1, [sp, #12]\n"
        "ldr r2, [sp, #16]\n"
        "ldr r3, [sp, #20]\n"
        "add sp, sp, #28\n"
        "pop {pc}\n"
    );
}

#endif
