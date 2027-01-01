/*
 * Minimal AES-128 encryption (FIPS-197) for Zigbee CCM*.
 *
 * Only the forward cipher is needed: CCM* uses AES encryption for both the
 * CBC-MAC and the CTR keystream.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZB_AES_H_
#define ZB_AES_H_

#include <stdint.h>

struct zb_aes128 {
	uint8_t rk[176];
};

void zb_aes128_init(struct zb_aes128 *ctx, const uint8_t key[16]);
void zb_aes128_encrypt_block(const struct zb_aes128 *ctx, const uint8_t in[16], uint8_t out[16]);

#endif /* ZB_AES_H_ */
