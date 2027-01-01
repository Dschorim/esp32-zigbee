/*
 * Zigbee CCM* (Annex A of the Zigbee specification) with L=2, 13-byte nonce.
 *
 * Security levels (bits 0..2 of the security control field):
 *   0: none              1: MIC-32          2: MIC-64        3: MIC-128
 *   4: encryption        5: ENC-MIC-32      6: ENC-MIC-64    7: ENC-MIC-128
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZB_CCM_H_
#define ZB_CCM_H_

#include <stdbool.h>
#include <stdint.h>

#define ZB_CCM_NONCE_LEN 13u

unsigned zb_ccm_mic_len(uint8_t security_level);

/* Encrypt/authenticate according to the Zigbee CCM* instantiation.
 * aad is authenticated but not encrypted. For security levels without
 * encryption (0..3), pass plain_len=0 and put the authenticated payload in
 * aad; cipher may be NULL. Returns false on invalid parameters. */
bool zb_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[ZB_CCM_NONCE_LEN],
		    uint8_t security_level, const uint8_t *aad, unsigned aad_len,
		    const uint8_t *plain, unsigned plain_len,
		    uint8_t *cipher, uint8_t *mic_out);

/* Verify and decrypt. For levels without encryption pass cipher_len=0 and
 * put the authenticated payload in aad. Returns false if authentication
 * fails or parameters are invalid. */
bool zb_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[ZB_CCM_NONCE_LEN],
		    uint8_t security_level, const uint8_t *aad, unsigned aad_len,
		    const uint8_t *cipher, unsigned cipher_len,
		    const uint8_t *mic_in, uint8_t *plain_out);

#endif /* ZB_CCM_H_ */
