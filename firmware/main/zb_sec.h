/*
 * Zigbee NWK/APS auxiliary security header handling and CCM* frame
 * protection (Zigbee specification chapter 4, Annex A).
 *
 * On the wire the security level sub-field is zeroed by the sender after
 * CCM* protection; the receiver restores its configured nwkSecurityLevel
 * (normally 5, ENC-MIC-32) before building the nonce and AAD, for both NWK
 * and APS frames including APS commands. The auxiliary header layout itself
 * (extended source address, key sequence number) is determined by the key
 * identifier and extended-nonce bits, which are preserved on the wire.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZB_SEC_H_
#define ZB_SEC_H_

#include <stdbool.h>
#include <stdint.h>

#include "zb_ccm.h"

#define ZB_SEC_LEVEL_NONE        0u
#define ZB_SEC_LEVEL_MIC32       1u
#define ZB_SEC_LEVEL_MIC64       2u
#define ZB_SEC_LEVEL_MIC128      3u
#define ZB_SEC_LEVEL_ENC         4u
#define ZB_SEC_LEVEL_ENC_MIC32   5u
#define ZB_SEC_LEVEL_ENC_MIC64   6u
#define ZB_SEC_LEVEL_ENC_MIC128  7u

#define ZB_SEC_KEY_DATA          0u
#define ZB_SEC_KEY_NETWORK       1u
#define ZB_SEC_KEY_TRANSPORT     2u
#define ZB_SEC_KEY_LOAD          3u

/* One-octet domain inputs for the Zigbee keyed hash (spec 4.5.3). */
#define ZB_SEC_DERIVE_TRANSPORT  0x00u
#define ZB_SEC_DERIVE_LOAD       0x02u
#define ZB_SEC_DERIVE_VERIFY     0x03u

/* APS Aux Security Control Verified Frame Counter bit (R23.2 Table 4-41). */
#define ZB_SEC_CTRL_VERIFIED_FC  0x40u

/* Default Zigbee Alliance / Trust Center link key ("ZigBeeAlliance09"). */
extern const uint8_t zb_sec_default_tc_link_key[16];

/* AES-MMO hash (Zigbee spec B.1.3 / C.5) and the keyed hash (HMAC over
 * AES-MMO, spec B.1.4 / C.6). */
void zb_sec_aes_mmo(const uint8_t *msg, unsigned len, uint8_t out[16]);
void zb_sec_keyed_hash(const uint8_t key[16], const uint8_t *text, unsigned text_len,
		       uint8_t out[16]);
/* Derive a working key from a link key with a one-octet domain input:
 * key-transport (0x00), key-load (0x02) or verify-key hash (0x03). */
void zb_sec_derive_key(const uint8_t link_key[16], uint8_t domain, uint8_t out[16]);

struct zb_sec_aux {
	uint8_t security_control; /* raw octet as carried on the wire */
	uint8_t security_level;   /* raw low 3 bits (normally 0 on the wire) */
	uint8_t key_id;           /* bits 3..4 */
	bool extended_nonce;      /* bit 5: source address field present */
	bool verified_fc;         /* bit 6: APS Verified Frame Counter (R23.2) */
	uint32_t frame_counter;
	uint64_t source_ext;
	bool has_source_ext;
	uint8_t key_seq;
	bool has_key_seq;
	unsigned header_len;
};

/* Parse an auxiliary security header at p[0..len). Layout is driven by the
 * key-id and extended-nonce bits, not by the (possibly zeroed) level. */
bool zb_sec_parse_aux(const uint8_t *p, unsigned len, struct zb_sec_aux *out);

/* Build an auxiliary header using the given effective security level.
 * Returns the header length, or 0 if cap is too small. */
unsigned zb_sec_build_aux(uint8_t *out, unsigned cap, uint8_t security_level, uint8_t key_id,
			  bool extended_nonce, uint32_t frame_counter, uint64_t source_ext,
			  uint8_t key_seq);
unsigned zb_sec_build_aux_ex(uint8_t *out, unsigned cap, uint8_t security_level, uint8_t key_id,
			     bool extended_nonce, bool verified_fc, uint32_t frame_counter,
			     uint64_t source_ext, uint8_t key_seq);

/* Build the 13-octet CCM* nonce: source_ext (LE64) || frame_counter (LE32)
 * || security_control. */
void zb_sec_build_nonce(uint8_t nonce[ZB_CCM_NONCE_LEN], uint64_t source_ext,
			uint32_t frame_counter, uint8_t security_control);

/* Protect an NWK frame: output = NwkHeader || AuxHeader(level zeroed on
 * wire) || ciphertext || MIC. The NWK key identifier is network key (1) and
 * the extended source address is always included. */
bool zb_sec_nwk_encrypt(const uint8_t key[16], const uint8_t *nwk_header,
			unsigned nwk_header_len, const uint8_t *payload,
			unsigned payload_len, uint8_t security_level, uint8_t key_seq,
			uint32_t frame_counter, uint64_t source_ext, uint8_t *out,
			unsigned out_cap, unsigned *out_len);

/* Verify and decrypt an NWK frame. frame starts at the NWK frame control
 * field; nwk_header_len is the length of the cleartext NWK header before the
 * auxiliary header. The effective security level is nwk_security_level
 * (normally 5), replacing the zeroed on-wire level. If the auxiliary header
 * has no source address, fallback_source_ext is used for the nonce. */
bool zb_sec_nwk_decrypt(const uint8_t key[16], const uint8_t *frame, unsigned frame_len,
			unsigned nwk_header_len, uint8_t nwk_security_level,
			uint64_t fallback_source_ext, bool has_fallback_source_ext,
			uint8_t *plain, unsigned plain_cap, unsigned *plain_len,
			struct zb_sec_aux *aux_out);

/* Protect an APS frame: output = ApsHeader || AuxHeader(level zeroed on
 * wire) || ciphertext || MIC. key_id may be DATA, NETWORK, TRANSPORT or
 * LOAD. The nonce uses source_ext; the auxiliary header carries it only when
 * extended_nonce is true. */
bool zb_sec_aps_encrypt(const uint8_t key[16], const uint8_t *aps_header,
			unsigned aps_header_len, const uint8_t *payload,
			unsigned payload_len, uint8_t security_level, uint8_t key_id,
			bool extended_nonce, uint8_t key_seq, uint32_t frame_counter,
			uint64_t source_ext, uint8_t *out, unsigned out_cap,
			unsigned *out_len);
bool zb_sec_aps_encrypt_ex(const uint8_t key[16], const uint8_t *aps_header,
			   unsigned aps_header_len, const uint8_t *payload,
			   unsigned payload_len, uint8_t security_level, uint8_t key_id,
			   bool extended_nonce, bool verified_fc, uint8_t key_seq,
			   uint32_t frame_counter, uint64_t source_ext, uint8_t *out,
			   unsigned out_cap, unsigned *out_len);

/* BDB 3.1 §6.11 Install Code CRC-16/X-25 and AES-MMO-128 key derivation. */
uint16_t zb_sec_install_code_crc16(const uint8_t *data, unsigned len);
bool zb_sec_install_code_key(const uint8_t *code, unsigned len, uint8_t out[16]);

/* Core R23.2 Table 2-128 / §4.6.3.8 APS Frame Counter Challenge MIC-64. */
bool zb_sec_aps_challenge_mic(const uint8_t link_key[16], uint64_t responder_eui64,
			      const uint8_t challenge[8], uint32_t outgoing_aps_fc,
			      uint32_t challenge_fc, uint8_t mic_out[8]);
bool zb_sec_aps_challenge_verify(const uint8_t link_key[16], uint64_t responder_eui64,
				 const uint8_t challenge[8], uint32_t outgoing_aps_fc,
				 uint32_t challenge_fc, const uint8_t mic[8]);

/* Verify and decrypt an APS frame. The effective level is nwk_security_level
 * for all APS frames (spec 4.4.1.1), including APS command frames such as
 * Transport Key; aps_frame_control is accepted for API compatibility. The
 * nonce source address is the auxiliary header's extended source if present,
 * otherwise source_ext. */
bool zb_sec_aps_decrypt(const uint8_t key[16], const uint8_t *frame, unsigned frame_len,
			unsigned aps_header_len, uint8_t aps_frame_control,
			uint8_t nwk_security_level, uint64_t source_ext,
			bool has_source_ext, uint8_t *plain, unsigned plain_cap,
			unsigned *plain_len, struct zb_sec_aux *aux_out);

#endif /* ZB_SEC_H_ */
