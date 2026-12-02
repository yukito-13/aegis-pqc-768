
#include <stdint.h>

#define Q 3329
#define INV_128 3303

static inline int32_t mod_q(int32_t x) {
    int32_t r = x % Q;
    return r < 0 ? r + Q : r;
}

void c_ntt(int32_t f[256], const int32_t zetas[128]) {
    int i = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int32_t zeta = zetas[i++];
            for (int j = start; j < start + len; j++) {
                int32_t t = mod_q(zeta * f[j + len]);
                f[j + len] = mod_q(f[j] - t);
                f[j] = mod_q(f[j] + t);
            }
        }
    }
}

void c_inv_ntt(int32_t f[256], const int32_t zetas[128]) {
    int i = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int32_t zeta = zetas[i--];
            for (int j = start; j < start + len; j++) {
                int32_t t = f[j];
                f[j] = mod_q(t + f[j + len]);
                f[j + len] = mod_q(zeta * (f[j + len] - t));
            }
        }
    }
    for (int j = 0; j < 256; j++) {
        f[j] = mod_q(f[j] * INV_128);
    }
}

void c_multiply_ntts(const int32_t f[256], const int32_t g[256], int32_t h[256], const int32_t zetas_bm[128]) {
    for (int i = 0; i < 128; i++) {
        int idx = 2 * i;
        int32_t a0 = f[idx], a1 = f[idx + 1];
        int32_t b0 = g[idx], b1 = g[idx + 1];
        int32_t gamma = zetas_bm[i];
        h[idx] = mod_q(a0 * b0 + mod_q(a1 * b1) * gamma);
        h[idx + 1] = mod_q(a0 * b1 + a1 * b0);
    }
}
