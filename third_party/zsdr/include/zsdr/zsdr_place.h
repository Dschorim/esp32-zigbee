/*
 * Minimal host/embedded shim for zsdr's placement macros.
 *
 * Upstream zsdr uses ZSDR_CODE()/ZSDR_DATA() to place hot code and data in
 * ESP32 memory regions. On the host, and in portable C, these expand to
 * nothing. In an ESP-IDF firmware build they place hot code in IRAM and
 * lookup tables in DRAM so the receiver does not pay flash cache latency.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZSDR_PLACE_H_
#define ZSDR_PLACE_H_

#ifdef ESP_PLATFORM
#include "esp_attr.h"
#define ZSDR_CODE(cat, fn) IRAM_ATTR
#define ZSDR_DATA(cat, name) DRAM_ATTR
#define ZSDR_DATA_F(cat, name, flag) DRAM_ATTR
#define ZSDR_DATA_F2(cat, name, flag1, flag2) DRAM_ATTR
#else
#define ZSDR_CODE(cat, fn)
#define ZSDR_DATA(cat, name)
#define ZSDR_DATA_F(cat, name, flag)
#define ZSDR_DATA_F2(cat, name, flag1, flag2)
#endif

#endif /* ZSDR_PLACE_H_ */
