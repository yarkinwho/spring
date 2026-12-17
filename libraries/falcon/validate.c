#include "upstream/inner.h"

/* Use the same coefficient decoder as falcon_verify when importing a policy. */
int falcon1024_validate_public_key(const uint8_t* data, size_t size) {
   uint16_t coefficients[1024];
   return size == 1793 && data[0] == 10 &&
          Zf(modq_decode)(coefficients, 10, data + 1, size - 1) == size - 1;
}

/*
 * falcon_make_public reads only f and g. Before signing with an imported
 * key, also check the encoded F and the NTRU equation over the integers.
 * The caller supplies and wipes 8 KiB of 16-bit aligned scratch space.
 */
int falcon1024_validate_private_key(const uint8_t* data, size_t size, uint8_t* tmp) {
   enum { logn = 10, n = 1 << logn };
   int8_t* f = (int8_t*)tmp;
   int8_t* g = f + n;
   int8_t* F = g + n;
   int8_t* G = F + n;
   size_t offset = 1;
   int8_t* polys[] = { f, g, F };

   if (size != 2305 || data[0] != 0x50 + logn)
      return 0;
   for (unsigned i = 0; i < 3; ++i) {
      unsigned bits = i == 2 ? Zf(max_FG_bits)[logn] : Zf(max_fg_bits)[logn];
      size_t len = Zf(trim_i8_decode)(polys[i], logn, bits, data + offset, size - offset);
      if (!len)
         return 0;
      offset += len;
   }
   if (offset != size || !Zf(complete_private)(G, f, g, F, logn, tmp + 4*n))
      return 0;

   /* Check fG - gF = q modulo x^1024 + 1, with the same norm bound as keygen. */
   unsigned norm = 0;
   unsigned invalid = 0;
   for (int i = 0; i < n; ++i) {
      int32_t value = 0;
      norm += f[i]*f[i] + g[i]*g[i];
      for (int j = 0; j <= i; ++j)
         value += f[j]*G[i-j] - g[j]*F[i-j];
      for (int j = i+1; j < n; ++j)
         value -= f[j]*G[n+i-j] - g[j]*F[n+i-j];
      invalid |= value != (i == 0 ? 12289 : 0);
   }
   return !invalid && norm < 16823;
}
