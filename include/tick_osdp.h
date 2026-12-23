// Copyright (C) 2024, 2025 Jakub "lenwe" Kramarz
// This file is part of The Tick.
//
// The Tick is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The Tick is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License

#ifndef TICK_OSDP_H
#define TICK_OSDP_H

#include <Arduino.h>

void osdp_disable_transceiver(void);
void osdp_init(void);
void osdp_loop(void);

#ifdef USE_OSDP

// Sensitive plaintext evidence; callers must enforce authentication and avoid
// caching. The file may not exist. Clearing does not guarantee flash erasure.
const char *osdp_secret_audit_path();
bool osdp_clear_secret_audit();
struct OsdpAuditFailures {
  uint32_t open;
  uint32_t write;
  uint32_t full;
  uint32_t remove;
};
// Metadata only, since boot; counters saturate rather than wrap.
OsdpAuditFailures osdp_secret_audit_failures();

#include <osdp.hpp>

void osdp_drain();
void osdp_restore();

int osdp_serial_send_func(void *data, uint8_t *buf, int len);
int osdp_serial_recv_func(void *data, uint8_t *buf, int len);

void osdp_transmit_id(String sendValue, unsigned long bitcount);
void osdp_transmit_keypress(String digits);

int osdp_pd_event_handler(void *data, struct osdp_cmd *cmd);
int osdp_cp_event_handler(void *data, int pd, struct osdp_event *event);

// --- CP-side assessment API (see docs/osdp-assessment-plan.md) ---
int osdp_cp_cmd_led(uint8_t reader, uint8_t led_no, uint8_t on_color,
                    uint8_t off_color, uint16_t timer_count);
int osdp_cp_cmd_buzzer(uint8_t reader, uint8_t control, uint8_t on_count,
                       uint8_t off_count, uint8_t rep_count);
int osdp_cp_cmd_text(uint8_t reader, uint8_t control, uint8_t temp_time,
                     uint8_t row, uint8_t col, const String &text);
int osdp_cp_cmd_output(uint8_t output_no, uint8_t control_code,
                       uint16_t timer_count);
int osdp_cp_cmd_status(int report_type);
int osdp_cp_cmd_mfg(uint32_t vendor_code, uint8_t command,
                    const uint8_t *data, uint8_t len);
int osdp_cp_cmd_comset(uint8_t address, uint32_t baud_rate);
int osdp_cp_cmd_keyset(uint8_t key_type, const uint8_t *key16);

// Start the non-blocking standard PD assessment job (CP mode only).
bool osdp_start_assessment();
bool osdp_assessment_running();

// Bus discovery scan (CP mode only): read-only POLL/ID/CAP sweep over
// addresses x baud rates. Never attempts a secure channel, never sends
// commands that change the PD. One probe context at a time (heap-bounded).
bool osdp_scan_start(const uint32_t *bauds, uint8_t baud_count,
                     uint8_t addr_min, uint8_t addr_max);
bool osdp_scan_stop();
bool osdp_scan_running();
// Progress + per-responder results JSON. Never contains key material.
String osdp_scan_json();

// JSON status/report for the HTTP interface. Never contains key material.
String osdp_status_json();
String osdp_report_json();
void osdp_reset_stats();

// Passive verbatim frame capture (both roles): a bounded rolling ring of the
// frames the UART tap sees. Research-tool policy (maintainer decision
// 2026-12-23): captures are verbatim -- key material or credentials on the
// wire appear in the dump, so capture files must be handled as sensitive.
// Download endpoints stay auth-gated like every other OSDP route.
bool osdp_capture_start(size_t ring_bytes);  // clamped to 4..128 KiB
bool osdp_capture_stop();                    // keep the buffer for download
void osdp_capture_clear();                   // free buffer + counters
bool osdp_capture_recording();
bool osdp_capture_has_data();
uint32_t osdp_capture_frames();
uint32_t osdp_capture_dropped();
uint32_t osdp_capture_bytes();
// "<millis> TX|RX <hex>" lines -- the input format of tools/osdp_dissect.py.
String osdp_capture_dump();
// Standard pcap (magic 0xa1b2c3d4, v2.4), linktype 162 = DLT_USER15, the
// private-use DLT LibOSDP uses for its own OSDP traces (OSDP_PCAP_LINK_TYPE).
// pcap carries frame bytes only; TX/RX direction lives in the text format.
String osdp_capture_pcap();

#else

void osdp_drain() {}
void osdp_restore() {}

#endif
#endif
