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

#include <Arduino.h>
#include <FS.h>
#include <SPIFFS.h>
#include "tick_utils.h"
#include "tick_osdp_tap.h"

#ifdef USE_OSDP
void osdp_reset_stats();
#endif

void osdp_disable_transceiver(void) {
#ifdef USE_OSDP
  osdp_reset_stats();
#endif
  // Driver disabled, outputs in High-Z state
  pinMode(osdp_pin_de, OUTPUT);
  pinMode(osdp_pin_tx, INPUT);
  digitalWrite(osdp_pin_de, LOW);
  digitalWrite(osdp_pin_tx, LOW);
  // Receiver disabled
  pinMode(osdp_pin_re, OUTPUT);
  pinMode(osdp_pin_rx, INPUT);
  digitalWrite(osdp_pin_re, HIGH);
  digitalWrite(osdp_pin_rx, LOW);

  // Disable terminator
  if(osdp_pin_term != -1) {
    pinMode(osdp_pin_term, OUTPUT);
    digitalWrite(osdp_pin_term, LOW);
  }

}

#ifdef USE_OSDP

#include <osdp.hpp>
#include <new>
#include "tick_osdp.h"

// C++ wrappers with an accessor for the C context (needed for
// osdp_pd_set_capabilities(), which the wrapper does not expose).
struct TickPD : OSDP::PeripheralDevice {
  osdp_t *ctx() { return _ctx; }
};
struct TickCP : OSDP::ControlPanel {
  osdp_t *ctx() { return _ctx; }
};

TickPD pd;
TickCP cp;

uint8_t osdp_scbk_raw[16];
uint8_t osdp_mk_raw[16];

// ---------------------------------------------------------------------------
// small helpers

static bool hexval(char c, uint8_t &out) {
  if (c >= '0' && c <= '9') { out = c - '0'; return true; }
  if (c >= 'a' && c <= 'f') { out = c - 'a' + 10; return true; }
  if (c >= 'A' && c <= 'F') { out = c - 'A' + 10; return true; }
  return false;
}

static bool parse_hex16(const String &s, uint8_t out[16]) {
  if (s.length() != 32) return false;
  for (int i = 0; i < 16; i++) {
    uint8_t hi, lo;
    if (!hexval(s[i * 2], hi) || !hexval(s[i * 2 + 1], lo)) return false;
    out[i] = (hi << 4) | lo;
  }
  return true;
}

static String bytes_to_hex(const uint8_t *data, size_t len) {
  String s;
  s.reserve(len * 2);
  for (size_t i = 0; i < len; i++) {
    s += c2h(data[i] >> 4);
    s += c2h(data[i] & 0xF);
  }
  return s;
}

// Stop rather than overwrite existing evidence when the fixed budget is full.
// No content from this file is sent to the ordinary log sinks.
static const char *const secret_audit_file = "/osdp-secret-audit.jsonl";
static const size_t secret_audit_limit = 65536;
static OsdpAuditFailures secret_audit_failures = {};

static void audit_failure(uint32_t &counter, const char *reason) {
  // Emit at most one diagnostic per failure kind per boot. Never include the
  // record, its data, or other caller-provided content in the diagnostic.
  if (counter == 0)
    output_debug_string(String("OSDP secret audit failure: ") + reason);
  if (counter != UINT32_MAX) ++counter;
}

OsdpAuditFailures osdp_secret_audit_failures() { return secret_audit_failures; }

const char *osdp_secret_audit_path() { return secret_audit_file; }

bool osdp_clear_secret_audit() {
  // An unmounted filesystem makes exists() look like an absent file.
  if (SPIFFS.totalBytes() == 0) {
    audit_failure(secret_audit_failures.remove, "filesystem unavailable");
    return false;
  }
  if (!SPIFFS.exists(secret_audit_file)) return true;
  if (SPIFFS.remove(secret_audit_file) && !SPIFFS.exists(secret_audit_file))
    return true;
  audit_failure(secret_audit_failures.remove, "remove");
  return false;
}

static void audit_secret(const char *event, const char *direction,
                         const char *outcome, int reader, int format,
                         int length, const uint8_t *data, size_t bytes) {
  if (!osdp_audit_secrets || !data || bytes == 0 || bytes > 64) return;
  String line = "{\"millis\":" + String(millis()) +
      ",\"event\":\"" + event + "\",\"direction\":\"" + direction +
      "\",\"outcome\":\"" + outcome + "\",\"address\":" + String(osdp_address) +
      ",\"reader\":" + String(reader) + ",\"format\":" + String(format) +
      ",\"length\":" + String(length) + ",\"data_hex\":\"" +
      bytes_to_hex(data, bytes) + "\"}\n";
  File f = SPIFFS.open(secret_audit_file, "a");
  if (!f) {
    audit_failure(secret_audit_failures.open, "open");
    return;
  }
  if (f.size() + line.length() > secret_audit_limit) {
    audit_failure(secret_audit_failures.full, "full");
  } else if (f.print(line) != line.length()) {
    audit_failure(secret_audit_failures.write, "short write");
  }
  f.close();
}

static void osdp_log(const String &facility, const String &text) {
  append_log(facility, text);
  DBG_OUTPUT_PORT.println(facility + ": " + text);
}

// Library diagnostics may include frame contents. Keep them out of every sink.
static int discard_osdp_library_log(const char *message) {
  (void)message;
  return 0;
}

static const char *security_mode_name(enum osdp_security_mode m) {
  switch (m) {
    case osdp_sec_plaintext: return "plaintext";
    case osdp_sec_install: return "install";
    case osdp_sec_enforce: return "enforce";
    case osdp_sec_scbk:
    default: return "scbk";
  }
}

// Resolve [osdp] security= + keys + role into the effective mode and
// whether an SCBK pointer should be handed to LibOSDP.
static enum osdp_security_mode resolve_security(bool has_scbk) {
  enum osdp_security_mode m = osdp_security_mode;
  if (osdp_security[0] == '\0') {
    // derived in loadConfig(); keep PD legacy: keyless PD == install mode
    if (!has_scbk && current_tick_mode == tick_mode_osdp_pd)
      m = osdp_sec_install;
  }
  if (m == osdp_sec_enforce && !has_scbk) {
    output_debug_string("OSDP enforce mode needs an SCBK; falling back to scbk/plaintext");
    m = has_scbk ? osdp_sec_scbk : osdp_sec_plaintext;
  }
  if (m == osdp_sec_scbk && !has_scbk) {
    output_debug_string("OSDP scbk mode without valid scbk=; running plaintext");
    m = osdp_sec_plaintext;
  }
  return m;
}

// Rewrite one key under [osdp] in /config.txt, preserving everything else.
static bool osdp_persist_config_kv(const char *key, const String &value) {
  File f = SPIFFS.open(CONFIG_FILE, "r");
  if (!f) return false;
  String content = f.readString();
  f.close();

  String want = String(key) + "=";
  String out;
  out.reserve(content.length() + 64);
  bool in_osdp = false, seen_osdp = false, replaced = false;
  int insert_at = -1;

  size_t pos = 0;
  while (pos < content.length()) {
    size_t nl = content.indexOf('\n', pos);
    size_t line_end = (nl == (size_t)-1) ? content.length() : nl;
    String line = content.substring(pos, line_end);
    String trimmed = line;
    trimmed.trim();
    if (trimmed.startsWith("[")) {
      if (in_osdp && insert_at < 0) insert_at = out.length();
      in_osdp = trimmed.equalsIgnoreCase("[osdp]");
      if (in_osdp) seen_osdp = true;
    } else if (in_osdp && !replaced && trimmed.startsWith(want)) {
      line = want + value;
      replaced = true;
    }
    out += line;
    if (nl != (size_t)-1) out += "\n";
    pos = (nl == (size_t)-1) ? content.length() : nl + 1;
  }
  if (!replaced) {
    String add = want + value + "\n";
    if (seen_osdp) {
      if (insert_at < 0) insert_at = out.length();
      out = out.substring(0, insert_at) + add + out.substring(insert_at);
    } else {
      out += "\n[osdp]\n" + add;
    }
  }
  File w = SPIFFS.open(CONFIG_FILE, "w");
  if (!w) return false;
  w.print(out);
  w.close();
  return true;
}

// ---------------------------------------------------------------------------
// passive frame capture (verbatim; both roles)
//
// Research-tool policy (maintainer decision 2026-12-23): the capture ring
// stores frames verbatim -- if key material or credentials are on the wire,
// they end up in the dump. Capture files must be handled as sensitive; the
// download endpoints stay auth-gated. The ring is a bounded rolling window:
// when full, whole oldest records are dropped (counted in capture_dropped).
// Record layout: [u32 millis][u16 len][u16 flags: bit0 = Tick transmitted].

static const size_t CAPTURE_RING_MIN = 4 * 1024;
static const size_t CAPTURE_RING_MAX = 128 * 1024;
static const size_t CAPTURE_RECORD_HDR = 8;

static uint8_t *capture_buf = nullptr;
static size_t capture_cap = 0;
static size_t capture_head = 0;
static uint32_t capture_frames = 0;
static uint32_t capture_dropped = 0;
static bool capture_recording = false;

static uint16_t capture_record_len(size_t off) {
  uint16_t len = 0;
  memcpy(&len, capture_buf + off + 4, sizeof(len));
  return len;
}

static void capture_append(uint32_t ts_ms, bool tx, const uint8_t *frame,
                           uint16_t len) {
  size_t rec = CAPTURE_RECORD_HDR + len;
  if (rec > capture_cap) {
    capture_dropped++;
    return;
  }
  if (capture_head + rec > capture_cap) {
    // Drop whole oldest records until the new one fits.
    size_t off = 0;
    while (off < capture_head && capture_head - off + rec > capture_cap) {
      size_t rs = CAPTURE_RECORD_HDR + capture_record_len(off);
      if (off + rs > capture_head) break;  // defensive: never over-read
      off += rs;
      capture_dropped++;
    }
    memmove(capture_buf, capture_buf + off, capture_head - off);
    capture_head -= off;
  }
  uint32_t ts = ts_ms;
  uint16_t flags = tx ? 1 : 0;
  memcpy(capture_buf + capture_head, &ts, sizeof(ts));
  memcpy(capture_buf + capture_head + 4, &len, sizeof(len));
  memcpy(capture_buf + capture_head + 6, &flags, sizeof(flags));
  memcpy(capture_buf + capture_head + CAPTURE_RECORD_HDR, frame, len);
  capture_head += rec;
  capture_frames++;
}

// ---------------------------------------------------------------------------
// frame tap (passive observation of everything the UART sees)

static osdp_tap::Parser tap;
struct ScopedEvidence {
  bool peer_scbkd_signal = false;
  bool own_scbkd_signal = false;
  bool own_keyset_sent = false;
  bool peer_chlng = false;
  bool peer_keyset = false;
  bool peer_plaintext_keyset = false;
  bool peer_plaintext_comset = false;
  bool peer_plaintext_out = false;
  bool peer_plaintext_filetx = false;
  bool peer_broadcast = false;
};
static ScopedEvidence evidence;
static uint32_t tap_rx_nak_sc_cond = 0;
static uint32_t tap_rx_nak_sc_unsup = 0;
static uint32_t tap_tx_nak_sc_cond = 0;
static uint32_t tap_tx_nak_sc_unsup = 0;

static void tap_frame_cb(void *ctx, bool tick_tx,
                         const osdp_tap::FrameInfo &info,
                         const uint8_t *frame, uint16_t len) {
  (void)ctx;
  // Verbatim capture runs before the parser buffer is scrubbed: structurally
  // valid frames only (resync noise is dropped); bad-check frames are kept as
  // line-error/tamper evidence. Policy: captures are verbatim, secrets included.
  if (capture_recording && capture_buf && info.valid)
    capture_append(millis(), tick_tx, frame, len);
  // The parser supplies its mutable internal buffer and no longer needs it
  // after decoding; avoid retaining completed frame payloads in RAM.
  memset(const_cast<uint8_t *>(frame), 0, len);
  if (!info.valid || !info.check_ok || !info.code_valid) return;
  bool expected_direction = current_tick_mode == tick_mode_osdp_cp
      ? (tick_tx != info.from_pd)
      : current_tick_mode == tick_mode_osdp_pd && (tick_tx == info.from_pd);
  if (!expected_direction) return;
  if (!tick_tx && !info.from_pd && info.broadcast)
    evidence.peer_broadcast = true;
  if (info.broadcast || (info.addr & 0x7f) != osdp_address) return;
  if (!info.from_pd) {
    bool signal = info.scb && info.scb_len >= 3 &&
        ((info.scb_type == osdp_tap::SCS_11 && info.code == osdp_tap::CODE_CHLNG) ||
         (info.scb_type == osdp_tap::SCS_13 && info.code == osdp_tap::CODE_SCRYPT)) &&
        info.scb_data0 == 0;
    if (tick_tx) {
      evidence.own_scbkd_signal |= signal;
      evidence.own_keyset_sent |= info.code == osdp_tap::CODE_KEYSET;
    } else {
      evidence.peer_scbkd_signal |= signal;
      evidence.peer_chlng |= info.scb_type == osdp_tap::SCS_11 && info.code == osdp_tap::CODE_CHLNG;
      evidence.peer_keyset |= info.code == osdp_tap::CODE_KEYSET;
      if (!info.scb) {
        evidence.peer_plaintext_keyset |= info.code == osdp_tap::CODE_KEYSET;
        evidence.peer_plaintext_comset |= info.code == osdp_tap::CODE_COMSET;
        evidence.peer_plaintext_out |= info.code == osdp_tap::CODE_OUT;
        evidence.peer_plaintext_filetx |= info.code == osdp_tap::CODE_FILETX;
      }
    }
  }
  // Secure replies require MAC validation, which this passive tap does not do.
  if (!info.from_pd || info.scb || info.code != osdp_tap::CODE_NAK) return;
  if (!tick_tx) {
    if (info.nak_code == osdp_tap::NAK_SC_COND) tap_rx_nak_sc_cond++;
    if (info.nak_code == osdp_tap::NAK_SC_UNSUP) tap_rx_nak_sc_unsup++;
  } else {
    if (info.nak_code == osdp_tap::NAK_SC_COND) tap_tx_nak_sc_cond++;
    if (info.nak_code == osdp_tap::NAK_SC_UNSUP) tap_tx_nak_sc_unsup++;
  }
}

static void tap_feed(const uint8_t *data, size_t len, bool tick_tx) {
  if (len) tap.feed(data, len, tick_tx, tap_frame_cb, nullptr);
}

// ---------------------------------------------------------------------------
// CP-side observed state (notifications + status masks)

static bool cp_online = false;
static bool cp_sc_active = false;
static bool cp_sc_scbkd = false;
static uint32_t cp_offline_events = 0;
static bool cp_status_reply_seen = false;

static void cp_refresh_state_from_masks() {
  uint8_t online_mask = 0, sc_mask = 0;
  cp.get_status_mask(&online_mask);
  cp.get_sc_status_mask(&sc_mask);
  cp_online = (online_mask & 0x01) != 0;
  cp_sc_active = (sc_mask & 0x01) != 0;
}

// ---------------------------------------------------------------------------
// assessment job (CP mode): discover -> posture -> harmless probes -> verdicts

enum AssessStep {
  ASSESS_IDLE,
  ASSESS_WAIT_ONLINE,
  ASSESS_STATUS,
  ASSESS_LED,
  ASSESS_BUZZER,
  ASSESS_OUT_NOP,
  ASSESS_DONE
};

static enum AssessStep assess_step = ASSESS_IDLE;
static uint32_t assess_deadline_ms = 0;
static uint32_t assess_offline_base = 0;
static bool assess_status_replied = false;
static bool assess_led_submitted = false;
static bool assess_buzzer_submitted = false;
static bool assess_out_submitted = false;
static bool assess_sc_at_start = false;

static void assess_finish();

static void assess_advance(enum AssessStep next, uint32_t wait_ms) {
  assess_step = next;
  assess_deadline_ms = millis() + wait_ms;
  assess_offline_base = cp_offline_events;
}

static void assess_tick() {
  if (assess_step == ASSESS_IDLE || assess_step == ASSESS_DONE) return;
  if (current_tick_mode != tick_mode_osdp_cp) { assess_step = ASSESS_DONE; return; }
  uint32_t now = millis();
  bool any_offline = cp_offline_events > assess_offline_base;
  switch (assess_step) {
    case ASSESS_WAIT_ONLINE:
      cp_refresh_state_from_masks();
      if (cp_online) {
        assess_sc_at_start = cp_sc_active;
        assess_status_replied = false;
        cp_status_reply_seen = false;
        osdp_cp_cmd_status(OSDP_STATUS_REPORT_LOCAL);
        assess_advance(ASSESS_STATUS, 2500);
      } else if (now >= assess_deadline_ms) {
        assess_finish();
      }
      break;
    case ASSESS_STATUS:
      if (cp_status_reply_seen || now >= assess_deadline_ms || any_offline) {
        assess_status_replied = cp_status_reply_seen;
        assess_led_submitted = osdp_cp_cmd_led(0, 0, OSDP_LED_COLOR_GREEN, OSDP_LED_COLOR_NONE, 10) == 0;
        assess_advance(ASSESS_LED, 1800);
      }
      break;
    case ASSESS_LED:
      if (now >= assess_deadline_ms || any_offline) {
        assess_buzzer_submitted = osdp_cp_cmd_buzzer(0, 2, 1, 0, 1) == 0;
        assess_advance(ASSESS_BUZZER, 1800);
      }
      break;
    case ASSESS_BUZZER:
      if (now >= assess_deadline_ms || any_offline) {
        assess_out_submitted = osdp_cp_cmd_output(0, 0, 0) == 0;  // control 0 = NOP
        assess_advance(ASSESS_OUT_NOP, 1800);
      }
      break;
    case ASSESS_OUT_NOP:
      if (now >= assess_deadline_ms || any_offline) {
        assess_finish();
      }
      break;
    default:
      break;
  }
}

static String bool_json(bool b) { return b ? "true" : "false"; }

static void result_append(const char *facility, const String &line) {
  File f = SPIFFS.open("/osdp-results.txt", "a");
  if (f) {
    f.println(line);
    f.close();
  }
  osdp_log(facility, line);
}

static void assess_finish() {
  assess_step = ASSESS_DONE;
  cp_refresh_state_from_masks();
  String line = "{\"kind\":\"pd_assessment\"";
  line += ",\"addr\":" + String(osdp_address);
  line += ",\"online\":" + bool_json(cp_online);
  line += ",\"sc_active\":" + bool_json(cp_sc_active);
  line += ",\"sc_at_start\":" + bool_json(assess_sc_at_start);
  line += ",\"local_scbkd_indication\":" + bool_json(cp_sc_scbkd);
  line += ",\"scbkd_signal_sent\":" + bool_json(evidence.own_scbkd_signal);
  line += ",\"keyset_sent_by_cp_lib\":" + bool_json(evidence.own_keyset_sent);
  line += ",\"status_event_seen_uncorrelated\":" + bool_json(assess_status_replied);
  line += ",\"led_submitted\":" + bool_json(assess_led_submitted);
  line += ",\"buzzer_submitted\":" + bool_json(assess_buzzer_submitted);
  line += ",\"output_nop_submitted\":" + bool_json(assess_out_submitted);
  line += ",\"command_acceptance\":\"inconclusive\"";
  line += ",\"pd_nak_sc_cond_rx\":" + String(tap_rx_nak_sc_cond);
  line += ",\"pd_nak_sc_unsup_rx\":" + String(tap_rx_nak_sc_unsup);
  line += ",\"security_mode\":\"" + String(security_mode_name(osdp_security_mode)) + "\"}";
  result_append("osdp-assess", line);
}

bool osdp_start_assessment() {
  if (current_tick_mode != tick_mode_osdp_cp || osdp_scan_running() ||
      assess_step == ASSESS_WAIT_ONLINE || assess_step == ASSESS_STATUS ||
      assess_step == ASSESS_LED || assess_step == ASSESS_BUZZER ||
      assess_step == ASSESS_OUT_NOP)
    return false;
  assess_status_replied = assess_led_submitted = assess_buzzer_submitted =
      assess_out_submitted = assess_sc_at_start = false;
  assess_advance(ASSESS_WAIT_ONLINE, 15000);
  return true;
}

bool osdp_assessment_running() {
  return assess_step != ASSESS_IDLE && assess_step != ASSESS_DONE;
}

// ---------------------------------------------------------------------------
// Bus discovery scan (CP mode): read-only sweep of addresses x baud rates.
//
// Each probe creates its own LibOSDP CP context for one (address, baud) pair
// and tears it down again -- one context at a time keeps heap use bounded, as
// the plan's "batched contexts" note requires. The configured PD context is
// NOT torn down; it simply stops being refreshed while the scan runs, because
// both contexts share the same UART channel. Only POLL/ID/CAP discovery
// traffic is generated: no secure channel is attempted, no actuation or
// reprovisioning commands are sent, and the broadcast address is excluded.

static void osdp_configure_uart(uint32_t baud);  // defined below

enum ScanState {
  SCAN_IDLE,
  SCAN_SETUP,
  SCAN_WAIT_ONLINE,
  SCAN_DISCOVERY,
  SCAN_FINISHED
};

struct ScanResult {
  uint8_t addr = 0;
  uint32_t baud = 0;
  bool online = false;
  bool id_seen = false;
  uint8_t version = 0;
  uint32_t vendor_code = 0;
  uint32_t model = 0;
  uint32_t serial_number = 0;
  uint32_t firmware_version = 0;
  uint8_t sc_level = 0;   // COMM_SECURITY capability level, 0 = not advertised
  uint8_t crc_level = 0;  // check-character capability level, 0 = not advertised
  uint8_t readers = 0;    // advertised reader count, 0 = not advertised
};

static const uint8_t SCAN_MAX_RESULTS = 64;
static const uint16_t SCAN_PROBE_OFFLINE_MS = 600;
static const uint16_t SCAN_PROBE_ONLINE_MS = 700;

static enum ScanState scan_state = SCAN_IDLE;
static uint32_t scan_bauds[5];
static uint8_t scan_baud_count = 0;
static uint8_t scan_baud_index = 0;
static uint8_t scan_addr = 0;
static uint8_t scan_addr_min = 1;
static uint8_t scan_addr_max = 126;
static uint32_t scan_probed = 0;
static uint32_t scan_found = 0;
static uint32_t scan_deadline_ms = 0;
static uint32_t scan_started_ms = 0;
static uint32_t scan_last_baud = 0;
static bool scan_stopped = false;
static osdp_t *scan_ctx = nullptr;
static ScanResult scan_results[SCAN_MAX_RESULTS];
static uint16_t scan_result_count = 0;

static osdp_pd_info_t scan_pd_info = {
    .name = "scan",
    .baud_rate = -1,
    .address = -1,
    .flags = 0,
    .cap = nullptr,
    .scbk = nullptr,
};

bool osdp_scan_running() {
  return scan_state == SCAN_SETUP || scan_state == SCAN_WAIT_ONLINE ||
         scan_state == SCAN_DISCOVERY;
}

static bool scan_baud_allowed(uint32_t b) {
  // OSDP standard rates; 230400 is a Tick-config extension, not a bus default.
  return b == 9600 || b == 19200 || b == 38400 || b == 57600 || b == 115200;
}

static void scan_teardown_ctx() {
  if (scan_ctx) {
    osdp_cp_teardown(scan_ctx);
    scan_ctx = nullptr;
  }
}

static void scan_finish() {
  scan_teardown_ctx();
  osdp_configure_uart(osdp_baudrate);
  scan_last_baud = 0;
  String bauds;
  for (uint8_t i = 0; i < scan_baud_count; i++) {
    if (i) bauds += ",";
    bauds += String(scan_bauds[i]);
  }
  result_append("osdp-scan",
                "{\"kind\":\"scan_summary\",\"probed\":" + String(scan_probed) +
                    ",\"found\":" + String(scan_found) + ",\"bauds\":[" + bauds +
                    "],\"addr_min\":" + String(scan_addr_min) + ",\"addr_max\":" +
                    String(scan_addr_max) + ",\"duration_ms\":" +
                    String(millis() - scan_started_ms) + ",\"stopped\":" +
                    bool_json(scan_stopped) + "}");
  scan_state = SCAN_FINISHED;
}

static void scan_next_target() {
  scan_teardown_ctx();
  if (scan_addr >= scan_addr_max) {
    scan_addr = scan_addr_min;
    scan_baud_index++;
    if (scan_baud_index >= scan_baud_count) {
      scan_finish();
      return;
    }
  } else {
    scan_addr++;
  }
  scan_state = SCAN_SETUP;
}

static void scan_record_current(bool online) {
  if (scan_result_count >= SCAN_MAX_RESULTS) return;
  ScanResult &r = scan_results[scan_result_count];
  r.addr = scan_addr;
  r.baud = scan_bauds[scan_baud_index];
  r.online = online;
  if (scan_ctx) {
    struct osdp_pd_id id = {};
    osdp_cp_get_pd_id(scan_ctx, 0, &id);
    r.id_seen = id.version != 0 || id.vendor_code != 0 || id.model != 0 ||
                id.serial_number != 0 || id.firmware_version != 0;
    r.version = id.version;
    r.vendor_code = id.vendor_code;
    r.model = id.model;
    r.serial_number = id.serial_number;
    r.firmware_version = id.firmware_version;
    for (int fc = 1; fc < OSDP_PD_CAP_SENTINEL; fc++) {
      struct osdp_pd_cap cap = {(uint8_t)fc, 0, 0};
      if (osdp_cp_get_capability(scan_ctx, 0, &cap) != 0) continue;
      if (fc == OSDP_PD_CAP_COMMUNICATION_SECURITY)
        r.sc_level = cap.compliance_level;
      else if (fc == 8)  // check character support (1 = CRC)
        r.crc_level = cap.compliance_level;
      else if (fc == OSDP_PD_CAP_READERS)
        r.readers = cap.num_items;
    }
  }
  if (!r.online && !r.id_seen) return;
  scan_found++;
  scan_result_count++;
  result_append("osdp-scan",
                "{\"kind\":\"scan_finding\",\"addr\":" + String(r.addr) +
                    ",\"baud\":" + String(r.baud) + ",\"online\":" + bool_json(r.online) +
                    ",\"id_seen\":" + bool_json(r.id_seen) + ",\"version\":" +
                    String(r.version) + ",\"vendor_code\":" + String(r.vendor_code) +
                    ",\"model\":" + String(r.model) + ",\"serial_number\":" +
                    String(r.serial_number) + ",\"firmware_version\":" +
                    String(r.firmware_version) + ",\"sc_level\":" +
                    String(r.sc_level) + ",\"crc_level\":" + String(r.crc_level) +
                    ",\"readers\":" + String(r.readers) + "}");
}

static void scan_begin_probe() {
  uint32_t baud = scan_bauds[scan_baud_index];
  if (baud != scan_last_baud) {
    osdp_configure_uart(baud);
    scan_last_baud = baud;
  }
  scan_pd_info.baud_rate = (int)baud;
  scan_pd_info.address = scan_addr;
  scan_pd_info.channel.data = nullptr;
  scan_pd_info.channel.id = 0;
  scan_pd_info.channel.recv = osdp_serial_recv_func;
  scan_pd_info.channel.send = osdp_serial_send_func;
  scan_pd_info.channel.flush = nullptr;
  scan_ctx = osdp_cp_setup(1, &scan_pd_info);
  if (!scan_ctx) {
    result_append("osdp-scan",
                  "{\"kind\":\"scan_error\",\"addr\":" + String(scan_addr) +
                      ",\"baud\":" + String(baud) + ",\"error\":\"setup_failed\"}");
    scan_next_target();
    return;
  }
  scan_deadline_ms = millis() + SCAN_PROBE_OFFLINE_MS;
  scan_state = SCAN_WAIT_ONLINE;
}

static void scan_tick(uint32_t now) {
  switch (scan_state) {
    case SCAN_SETUP:
      scan_begin_probe();
      break;
    case SCAN_WAIT_ONLINE: {
      osdp_cp_refresh(scan_ctx);
      osdp_cp_submit_command(scan_ctx, 0, nullptr);
      uint8_t online_mask = 0;
      osdp_get_status_mask(scan_ctx, &online_mask);
      if (online_mask & 0x01) {
        scan_deadline_ms = now + SCAN_PROBE_ONLINE_MS;
        scan_state = SCAN_DISCOVERY;
      } else if (now >= scan_deadline_ms) {
        scan_probed++;
        scan_next_target();
      }
      break;
    }
    case SCAN_DISCOVERY: {
      osdp_cp_refresh(scan_ctx);
      osdp_cp_submit_command(scan_ctx, 0, nullptr);
      if (now >= scan_deadline_ms) {
        scan_record_current(true);
        scan_probed++;
        scan_next_target();
      }
      break;
    }
    default:
      break;
  }
}

bool osdp_scan_start(const uint32_t *bauds, uint8_t baud_count,
                     uint8_t addr_min, uint8_t addr_max) {
  if (current_tick_mode != tick_mode_osdp_cp || osdp_scan_running() ||
      osdp_assessment_running() || !bauds || baud_count == 0 || baud_count > 5 ||
      addr_min < 1 || addr_max > 126 || addr_min > addr_max)
    return false;
  for (uint8_t i = 0; i < baud_count; i++)
    if (!scan_baud_allowed(bauds[i])) return false;
  for (uint8_t i = 0; i < baud_count; i++) scan_bauds[i] = bauds[i];
  scan_baud_count = baud_count;
  scan_baud_index = 0;
  scan_addr_min = addr_min;
  scan_addr_max = addr_max;
  scan_addr = addr_min;
  scan_probed = 0;
  scan_found = 0;
  scan_result_count = 0;
  for (ScanResult &r : scan_results) r = ScanResult();
  scan_stopped = false;
  scan_last_baud = 0;
  scan_started_ms = millis();
  scan_state = SCAN_SETUP;
  String baud_list;
  for (uint8_t i = 0; i < baud_count; i++) {
    if (i) baud_list += ",";
    baud_list += String(bauds[i]);
  }
  result_append("osdp-scan",
                "{\"kind\":\"scan_start\",\"bauds\":[" + baud_list +
                    "],\"addr_min\":" + String(addr_min) + ",\"addr_max\":" +
                    String(addr_max) + "}");
  return true;
}

bool osdp_scan_stop() {
  if (!osdp_scan_running()) return false;
  scan_stopped = true;
  scan_finish();
  return true;
}

String osdp_scan_json() {
  String j = "{\"running\":" + bool_json(osdp_scan_running());
  j += ",\"stopped\":" + bool_json(scan_stopped);
  j += ",\"bauds\":[";
  for (uint8_t i = 0; i < scan_baud_count; i++) {
    if (i) j += ",";
    j += String(scan_bauds[i]);
  }
  j += "]";
  j += ",\"addr_min\":" + String(scan_addr_min);
  j += ",\"addr_max\":" + String(scan_addr_max);
  if (osdp_scan_running()) {
    j += ",\"current_baud\":" + String(scan_bauds[scan_baud_index]);
    j += ",\"current_addr\":" + String(scan_addr);
  }
  j += ",\"probed\":" + String(scan_probed);
  j += ",\"found\":" + String(scan_found);
  j += ",\"duration_ms\":" + String(millis() - scan_started_ms);
  j += ",\"results\":[";
  for (uint16_t i = 0; i < scan_result_count; i++) {
    const ScanResult &r = scan_results[i];
    if (i) j += ",";
    j += "{\"addr\":" + String(r.addr) + ",\"baud\":" + String(r.baud) +
         ",\"online\":" + bool_json(r.online) + ",\"id_seen\":" + bool_json(r.id_seen) +
         ",\"version\":" + String(r.version) + ",\"vendor_code\":" + String(r.vendor_code) +
         ",\"model\":" + String(r.model) + ",\"serial_number\":" + String(r.serial_number) +
         ",\"firmware_version\":" + String(r.firmware_version) + ",\"sc_level\":" +
         String(r.sc_level) + ",\"crc_level\":" + String(r.crc_level) + ",\"readers\":" +
         String(r.readers) + "}";
  }
  j += "]}";
  return j;
}

// ---------------------------------------------------------------------------

osdp_pd_info_t pd_info[] = {{
    .name = "pd[101]",
    .baud_rate = -1,
    .address = -1,
    .flags = 0,
    .id =
        {
            .version = 1,
            .model = 153,
            .vendor_code = 31337,
            .serial_number = 0x01020304,
            .firmware_version = 0x0A0B0C0D,
        },
    .cap =
        (struct osdp_pd_cap[]){
            {.function_code = OSDP_PD_CAP_READER_LED_CONTROL,
             .compliance_level = 1,
             .num_items = 1},
            {.function_code = OSDP_PD_CAP_READERS,
             .compliance_level = 1,
             .num_items = 1},
            {.function_code = OSDP_PD_CAP_CARD_DATA_FORMAT,
             .compliance_level = 1,
             .num_items = 1},
            {OSDP_PD_CAP_SENTINEL, 0, 0} /* Sentinel */
        },
    .channel = {.data = nullptr,
                .id = 0,
                .recv = nullptr,
                .send = nullptr,
                .flush = nullptr},
    .scbk = nullptr,
}};

void osdp_drain(){
  // No OSDP bus injection.
}

void osdp_restore(){
  digitalWrite(wiegand_pin_d0, HIGH);
  digitalWrite(wiegand_pin_d1, HIGH);
}

int osdp_serial_send_func(void *data, uint8_t *buf, int len) {
  (void)(data);
  int written = osdp_serial->write(buf, (size_t)len);
  if (written > 0) tap_feed(buf, (size_t)written, true);
  return written;
}

int osdp_serial_recv_func(void *data, uint8_t *buf, int len) {
  (void)(data);
  int got = osdp_serial->read(buf, (size_t)len);
  if (got > 0) tap_feed(buf, (size_t)got, false);
  return got;
}

void osdp_transmit_id(String sendValue, unsigned long bitcount) {
  if (current_tick_mode != tick_mode_osdp_pd) return;
  if (bitcount == 0 || bitcount > 512) {
    osdp_log("osdp-pd", "tx refused: bitcount out of range");
    return;
  }
  if (sendValue.length() > 128) {
    osdp_log("osdp-pd", "tx refused: value too long");
    return;
  }
  osdp_event card_event = {
      .type = OSDP_EVENT_CARDREAD,
      .flags = 0,
      .cardread = osdp_event_cardread{
          .reader_no = 0, .format = OSDP_CARD_FMT_RAW_WIEGAND, .direction = 1}};

  card_event.cardread.length = bitcount;
  size_t nbytes = sendValue.length() / 2;
  if (nbytes > sizeof(card_event.cardread.data)) nbytes = sizeof(card_event.cardread.data);
  for (size_t i = 0; i < nbytes; i++) {
    card_event.cardread.data[i] =
        hex_to_byte(sendValue[i * 2]) << 4 | hex_to_byte(sendValue[i * 2 + 1]);
  }

  int result = pd.submit_event(&card_event);
  audit_secret("cardread", "tx", result == 0 ? "submitted" : "submission_failed",
               0, card_event.cardread.format, bitcount, card_event.cardread.data,
               (bitcount + 7) / 8);
}

void osdp_transmit_keypress(String digits) {
  if (current_tick_mode != tick_mode_osdp_pd) return;
  if (digits.length() == 0 || digits.length() > 16) return;
  osdp_event ev = {.type = OSDP_EVENT_KEYPRESS, .flags = 0};
  ev.keypress.reader_no = 0;
  ev.keypress.length = digits.length();
  for (int i = 0; i < digits.length(); i++)
    ev.keypress.data[i] = (uint8_t)digits[i];
  int result = pd.submit_event(&ev);
  audit_secret("keypress", "tx", result == 0 ? "submitted" : "submission_failed",
               0, -1, ev.keypress.length, ev.keypress.data, ev.keypress.length);
}

// ---------------------------------------------------------------------------
// PD role: commands from the CP under test

static bool pending_comset_apply = false;
static uint32_t pending_comset_baud = 0;

static bool baud_is_valid(uint32_t b) {
  return b == 9600 || b == 19200 || b == 38400 || b == 115200 || b == 230400;
}

int osdp_pd_event_handler(void *data, struct osdp_cmd *cmd) {
  (void)(data);
  if (!cmd) return -1;
  switch (cmd->id) {
    case OSDP_CMD_KEYSET: {
      // Persist BEFORE acking (returning 0): LibOSDP adopts the key in RAM
      // and drops the session once the ACK is sent.
      uint8_t key[16];
      memcpy(key, cmd->keyset.data, 16);
      String hex = bytes_to_hex(key, 16);
      bool ok = osdp_persist_config_kv("scbk", hex);
      audit_secret("keyset", "rx", ok ? "persisted_ack_pending" : "persist_failed",
                   -1, cmd->keyset.type, 16, key, sizeof(key));
      if (ok) {
        hex.toCharArray(osdp_scbk, sizeof(osdp_scbk));
        memcpy(osdp_scbk_raw, key, 16);
      }
      osdp_log("osdp-pd", String("KEYSET from CP") +
                              (ok ? " persisted" : " PERSIST FAILED"));
      memset(key, 0, sizeof(key));
      return ok ? 0 : -1;
    }
    case OSDP_CMD_COMSET:
      osdp_log("osdp-pd", "COMSET requested addr=" + String(cmd->comset.address) +
                              " baud=" + String(cmd->comset.baud_rate));
      return 0;
    case OSDP_CMD_COMSET_DONE: {
      bool ok_addr = osdp_persist_config_kv("address", String(cmd->comset.address));
      bool ok_baud = baud_is_valid(cmd->comset.baud_rate) &&
                     osdp_persist_config_kv("baudrate", String(cmd->comset.baud_rate));
      if (ok_addr) osdp_address = cmd->comset.address;
      if (ok_baud) {
        osdp_baudrate = cmd->comset.baud_rate;
        pending_comset_apply = true;
        pending_comset_baud = cmd->comset.baud_rate;
      }
      osdp_log("osdp-pd", String("COMSET applied addr=") + String(cmd->comset.address) +
                              " baud=" + String(cmd->comset.baud_rate) +
                              (ok_addr && ok_baud ? " persisted" : " persist PARTIAL/FAILED"));
      return 0;
    }
    case OSDP_CMD_LED:
      osdp_log("osdp-pd", "LED reader=" + String(cmd->led.reader) +
                              " no=" + String(cmd->led.led_number) +
                              " temp_ctrl=" + String(cmd->led.temporary.control_code) +
                              " perm_ctrl=" + String(cmd->led.permanent.control_code));
      return 0;
    case OSDP_CMD_BUZZER:
      osdp_log("osdp-pd", "BUZZER reader=" + String(cmd->buzzer.reader) +
                              " ctrl=" + String(cmd->buzzer.control_code));
      return 0;
    case OSDP_CMD_TEXT: {
      osdp_log("osdp-pd", "TEXT reader=" + String(cmd->text.reader));
      return 0;
    }
    case OSDP_CMD_OUTPUT:
      osdp_log("osdp-pd", "OUTPUT no=" + String(cmd->output.output_no) +
                              " ctrl=" + String(cmd->output.control_code) +
                              " timer=" + String(cmd->output.timer_count) +
                              " (ACKed, no outputs fitted)");
      return 0;
    case OSDP_CMD_STATUS:
      osdp_log("osdp-pd", "STATUS query type=" + String((int)cmd->status.type) +
                              " nr=" + String(cmd->status.nr_entries));
      return 0;
    case OSDP_CMD_MFG:
      osdp_log("osdp-pd", "MFG vendor=" + String(cmd->mfg.vendor_code) +
                              " cmd=" + String(cmd->mfg.command) +
                               " len=" + String(cmd->mfg.length));
      return 0;
    case OSDP_CMD_FILE_TX:
      osdp_log("osdp-pd", "FILE_TX id=" + String(cmd->file_tx.id) +
                              " (no file ops registered)");
      return 0;
    default:
      osdp_log("osdp-pd", "command id=" + String((int)cmd->id));
      return 0;
  }
}

// ---------------------------------------------------------------------------
// CP role: events from the PD under test

int osdp_cp_event_handler(void *data, int pd_idx, struct osdp_event *event) {
  (void)(data);
  (void)pd_idx;
  if (!event) return 0;
  switch (event->type) {
    case OSDP_EVENT_CARDREAD: {
      const auto &card = event->cardread;
      int max_length = card.format == OSDP_CARD_FMT_ASCII
          ? (int)sizeof(card.data) : (int)sizeof(card.data) * 8;
      if (card.length > 0 && card.length <= max_length) {
        int n = card.format == OSDP_CARD_FMT_ASCII ? card.length : (card.length + 7) / 8;
        audit_secret("cardread", "rx", "observed", card.reader_no, card.format,
                     card.length, card.data, n);
        // Feed the credential into the standard pipeline (log, BLE, LCD) in
        // the HEX:bits grammar the Wiegand tooling expects, so a Tick acting
        // as CP can relay what the PD under test reports.
        if (card.format == OSDP_CARD_FMT_ASCII) {
          String text;
          text.reserve(card.length);
          for (int i = 0; i < card.length; i++) text += (char)card.data[i];
          card_read_handler(text + ":" + String(card.length));
        } else {
          card_read_handler(bytes_to_hex(card.data, n) + ":" + String(card.length));
        }
      } else {
        osdp_log("osdp-cp", "CARDREAD ignored: length=" + String(card.length));
      }
      break;
    }
    case OSDP_EVENT_KEYPRESS: {
      const auto &key = event->keypress;
      if (key.length > 0 && key.length <= (int)sizeof(key.data))
        audit_secret("keypress", "rx", "observed", key.reader_no, -1,
                     key.length, key.data, key.length);
      osdp_log("osdp-cp", "KEYPRESS received");
      break;
    }
    case OSDP_EVENT_MFGREP:
      osdp_log("osdp-cp", "MFGREP vendor=" + String(event->mfgrep.vendor_code) +
                              " len=" + String(event->mfgrep.length));
      break;
    case OSDP_EVENT_STATUS:
      cp_status_reply_seen = true;
      osdp_log("osdp-cp", "STATUS reply type=" + String((int)event->status.type) +
                              " nr=" + String(event->status.nr_entries));
      break;
    case OSDP_EVENT_NOTIFICATION: {
      const struct osdp_event_notification &n = event->notif;
      if (n.type == OSDP_EVENT_NOTIFICATION_SC_STATUS) {
        cp_sc_active = n.arg0 != 0;
        cp_sc_scbkd = n.arg1 != 0;
        osdp_log("osdp-cp", String("SC status active=") + (cp_sc_active ? "1" : "0") +
                                " scbkd=" + (cp_sc_scbkd ? "1" : "0"));
      } else if (n.type == OSDP_EVENT_NOTIFICATION_PD_STATUS) {
        bool was = cp_online;
        cp_online = n.arg0 != 0;
        if (was && !cp_online) cp_offline_events++;
        osdp_log("osdp-cp", String("PD status online=") + (cp_online ? "1" : "0"));
      } else {
        osdp_log("osdp-cp", "notification type=" + String((int)n.type));
      }
      break;
    }
    default:
      osdp_log("osdp-cp", "event type=" + String((int)event->type));
      break;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// CP command submission (used by HTTP API and the assessment job)

static int cp_submit(struct osdp_cmd *cmd) {
  if (current_tick_mode != tick_mode_osdp_cp) return -1;
  return cp.submit_command(0, cmd);
}

int osdp_cp_cmd_led(uint8_t reader, uint8_t led_no, uint8_t on_color,
                    uint8_t off_color, uint16_t timer_count) {
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_LED;
  cmd.led.reader = reader;
  cmd.led.led_number = led_no;
  cmd.led.temporary.control_code = 2;
  cmd.led.temporary.on_color = on_color;
  cmd.led.temporary.off_color = off_color;
  cmd.led.temporary.timer_count = timer_count;
  return cp_submit(&cmd);
}

int osdp_cp_cmd_buzzer(uint8_t reader, uint8_t control, uint8_t on_count,
                       uint8_t off_count, uint8_t rep_count) {
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_BUZZER;
  cmd.buzzer.reader = reader;
  cmd.buzzer.control_code = control;
  cmd.buzzer.on_count = on_count;
  cmd.buzzer.off_count = off_count;
  cmd.buzzer.rep_count = rep_count;
  return cp_submit(&cmd);
}

int osdp_cp_cmd_text(uint8_t reader, uint8_t control, uint8_t temp_time,
                     uint8_t row, uint8_t col, const String &text) {
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_TEXT;
  cmd.text.reader = reader;
  cmd.text.control_code = control;
  cmd.text.temp_time = temp_time;
  cmd.text.offset_row = row;
  cmd.text.offset_col = col;
  size_t n = text.length() < OSDP_CMD_TEXT_MAX_LEN ? text.length() : OSDP_CMD_TEXT_MAX_LEN;
  cmd.text.length = (uint8_t)n;
  for (size_t i = 0; i < n; i++) cmd.text.data[i] = (uint8_t)text[i];
  return cp_submit(&cmd);
}

int osdp_cp_cmd_output(uint8_t output_no, uint8_t control_code,
                       uint16_t timer_count) {
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_OUTPUT;
  cmd.output.output_no = output_no;
  cmd.output.control_code = control_code;
  cmd.output.timer_count = timer_count;
  return cp_submit(&cmd);
}

int osdp_cp_cmd_status(int report_type) {
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_STATUS;
  cmd.status.type = (enum osdp_status_report_type)report_type;
  cmd.status.nr_entries = 0;
  return cp_submit(&cmd);
}

int osdp_cp_cmd_mfg(uint32_t vendor_code, uint8_t command,
                    const uint8_t *data, uint8_t len) {
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_MFG;
  cmd.mfg.vendor_code = vendor_code;
  cmd.mfg.command = command;
  cmd.mfg.length = len;
  if (data && len) memcpy(cmd.mfg.data, data, len < OSDP_CMD_MFG_MAX_DATALEN ? len : OSDP_CMD_MFG_MAX_DATALEN);
  return cp_submit(&cmd);
}

int osdp_cp_cmd_comset(uint8_t address, uint32_t baud_rate) {
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_COMSET;
  cmd.comset.address = address;
  cmd.comset.baud_rate = baud_rate;
  return cp_submit(&cmd);
}

int osdp_cp_cmd_keyset(uint8_t key_type, const uint8_t *key16) {
  if (!key16) return -1;
  struct osdp_cmd cmd = {};
  cmd.id = OSDP_CMD_KEYSET;
  cmd.keyset.type = key_type;  // 1 = SCBK, 0 = master key (derived by lib)
  cmd.keyset.length = 16;
  memcpy(cmd.keyset.data, key16, 16);
  int result = cp_submit(&cmd);
  audit_secret("keyset", "tx", result == 0 ? "submitted" : "submission_failed",
               -1, key_type, 16, key16, 16);
  return result;
}

// ---------------------------------------------------------------------------
// status / report JSON (no key material)

static const char *mode_name() {
  return current_tick_mode == tick_mode_osdp_cp ? "osdp_cp"
         : current_tick_mode == tick_mode_osdp_pd ? "osdp_pd" : "other";
}

String osdp_status_json() {
  const osdp_tap::Stats &st = tap.stats();
  String j = "{";
  j += "\"mode\":\"" + String(mode_name()) + "\"";
  j += ",\"security\":\"" + String(security_mode_name(osdp_security_mode)) + "\"";
  j += ",\"address\":" + String(osdp_address);
  j += ",\"baudrate\":" + String(osdp_baudrate);
  j += ",\"tap_frames_tx\":" + String(st.frames_tx);
  j += ",\"tap_frames_rx\":" + String(st.frames_rx);
  j += ",\"tap_plaintext_tx\":" + String(st.plaintext_tx);
  j += ",\"tap_plaintext_rx\":" + String(st.plaintext_rx);
  j += ",\"tap_bad_check_rx\":" + String(st.bad_check_rx);
  j += ",\"tap_bad_check_tx\":" + String(st.bad_check_tx);
  j += ",\"tap_scbkd_signal_rx\":" + String(evidence.peer_scbkd_signal ? 1 : 0);
  j += ",\"tap_scbkd_signal_tx\":" + String(evidence.own_scbkd_signal ? 1 : 0);
  j += ",\"tap_peer_chlng\":" + String(evidence.peer_chlng ? 1 : 0);
  j += ",\"tap_peer_plaintext_keyset\":" + String(evidence.peer_plaintext_keyset ? 1 : 0);
  j += ",\"tap_peer_keyset\":" + String(evidence.peer_keyset ? 1 : 0);
  j += ",\"tap_peer_plaintext_comset\":" + String(evidence.peer_plaintext_comset ? 1 : 0);
  j += ",\"tap_peer_plaintext_out\":" + String(evidence.peer_plaintext_out ? 1 : 0);
  j += ",\"tap_peer_broadcast_cmds\":" + String(st.peer_broadcast_cmds);
  j += ",\"tap_checksum_frames_rx\":" + String(st.checksum_mode_rx);
  j += ",\"nak_sc_cond_rx\":" + String(tap_rx_nak_sc_cond);
  j += ",\"nak_sc_unsup_rx\":" + String(tap_rx_nak_sc_unsup);
  j += ",\"assess_running\":" + bool_json(osdp_assessment_running());
  j += ",\"scan_running\":" + bool_json(osdp_scan_running());
  j += ",\"capture_recording\":" + bool_json(capture_recording);
  j += ",\"capture_has_data\":" + bool_json(capture_buf != nullptr);
  j += ",\"capture_frames\":" + String(capture_frames);
  j += ",\"capture_dropped\":" + String(capture_dropped);
  j += ",\"capture_bytes\":" + String((uint32_t)capture_head);

  if (current_tick_mode == tick_mode_osdp_cp) {
    cp_refresh_state_from_masks();
    struct osdp_pd_id id = {};
    cp.get_pd_id(0, &id);
    j += ",\"online\":" + bool_json(cp_online);
    j += ",\"sc_active\":" + bool_json(cp_sc_active);
    j += ",\"scbkd_used\":" + bool_json(cp_sc_scbkd);
    j += ",\"offline_events\":" + String(cp_offline_events);
    j += ",\"pd_id\":{\"version\":" + String(id.version) +
         ",\"model\":" + String(id.model) +
         ",\"vendor_code\":" + String(id.vendor_code) +
         ",\"serial_number\":" + String(id.serial_number) +
         ",\"firmware_version\":" + String(id.firmware_version) + "}";
    j += ",\"caps\":[";
    bool first = true;
    for (int fc = 1; fc < OSDP_PD_CAP_SENTINEL; fc++) {
      struct osdp_pd_cap cap = {(uint8_t)fc, 0, 0};
      if (cp.get_capability(0, &cap) == 0 &&
          (cap.compliance_level || cap.num_items)) {
        if (!first) j += ",";
        first = false;
        j += "{\"fc\":" + String(cap.function_code) +
             ",\"level\":" + String(cap.compliance_level) +
             ",\"num\":" + String(cap.num_items) + "}";
      }
    }
    j += "]";
  } else if (current_tick_mode == tick_mode_osdp_pd) {
    j += ",\"pd_id\":{\"version\":1,\"model\":" + String(osdp_model) +
         ",\"vendor_code\":" + String(osdp_vendor_code) +
         ",\"serial_number\":" + String(osdp_serial_number) +
         ",\"firmware_version\":" + String(osdp_firmware_version) + "}";
  }
  j += "}";
  return j;
}

static String verdicts_to_json() {
  const osdp_tap::Stats &st = tap.stats();
  String v = "[";
  bool first = true;
  auto add = [&](const char *level, const char *check, const char *detail) {
    if (!first) v += ",";
    first = false;
    v += "{\"level\":\"" + String(level) + "\",\"check\":\"" + String(check) +
         "\",\"detail\":\"" + String(detail) + "\"}";
  };
  if (current_tick_mode == tick_mode_osdp_cp) {
    cp_refresh_state_from_masks();
    if (!cp_online) {
      add("INCONCLUSIVE", "pd_reachability", "PD is not currently online; check wiring/address/baud");
    } else {
      add("INFO", "local_sc_state", cp_sc_active
          ? "Local library reports secure channel active; wire session not independently verified"
          : "Local library reports no active secure channel; online state alone does not establish acceptance");
      if (evidence.own_keyset_sent)
        add("WARN", "keyset_sent", "LibOSDP sent KEYSET as part of provisioning flow");
    }
    if (evidence.own_scbkd_signal || cp_sc_scbkd)
      add("INCONCLUSIVE", "scbkd_acceptance", "Default-key signal or local indication does not establish peer acceptance");
    add("INCONCLUSIVE", "secure_channel", "No independently verified protected exchange is available");
    if (tap_rx_nak_sc_cond)
      add("INFO", "pd_nak_sc_cond", "PD sent plaintext NAK SC_COND; not correlated to a specific command");
  } else if (current_tick_mode == tick_mode_osdp_pd) {
    if (evidence.peer_plaintext_keyset)
      add("FAIL", "cp_plaintext_keyset", "CP sent KEYSET without secure channel");
    if (evidence.peer_plaintext_comset)
      add("FAIL", "cp_plaintext_comset", "CP sent COMSET without secure channel");
    if (evidence.peer_plaintext_out)
      add("FAIL", "cp_plaintext_output", "CP sent OUTPUT without secure channel");
    if (evidence.peer_plaintext_filetx)
      add("FAIL", "cp_plaintext_filetx", "CP sent FILETX without secure channel");
    if (evidence.peer_scbkd_signal)
      add("INCONCLUSIVE", "cp_scbkd_signal", "CP signalled SCBK-D; signal does not establish acceptance");
    if (evidence.peer_chlng)
      add("INCONCLUSIVE", "cp_attempts_sc", "CP initiated negotiation; a protected exchange is not verified");
    if (evidence.peer_broadcast)
      add("WARN", "cp_broadcast", "CP sent broadcast-address commands");
    if (osdp_security_mode == osdp_sec_install)
      add("WARN", "pd_install_mode", "Tick PD is in install mode: any CP can provision it over SCBK-D");
  }
  if (st.bad_check_rx || st.bad_check_tx)
    add("WARN", "bad_check_bytes", "frames with failed CRC/checksum observed");
  v += "]";
  return v;
}

String osdp_report_json() {
  return "{\"status\":" + osdp_status_json() +
         ",\"verdicts\":" + verdicts_to_json() + "}";
}

// ---------------------------------------------------------------------------
// capture control / export (policy note: see the ring section above)

bool osdp_capture_start(size_t ring_bytes) {
  if (capture_buf) return false;  // clear() first to restart
  if (ring_bytes < CAPTURE_RING_MIN) ring_bytes = CAPTURE_RING_MIN;
  if (ring_bytes > CAPTURE_RING_MAX) ring_bytes = CAPTURE_RING_MAX;
  uint8_t *buf = (uint8_t *)malloc(ring_bytes);
  if (!buf) return false;
  capture_buf = buf;
  capture_cap = ring_bytes;
  capture_head = 0;
  capture_frames = capture_dropped = 0;
  capture_recording = true;
  return true;
}

bool osdp_capture_stop() {
  if (!capture_buf) return false;
  capture_recording = false;
  return true;
}

void osdp_capture_clear() {
  free(capture_buf);
  capture_buf = nullptr;
  capture_cap = capture_head = 0;
  capture_frames = capture_dropped = 0;
  capture_recording = false;
}

bool osdp_capture_recording() { return capture_recording; }
bool osdp_capture_has_data() { return capture_buf != nullptr; }
uint32_t osdp_capture_frames() { return capture_frames; }
uint32_t osdp_capture_dropped() { return capture_dropped; }
uint32_t osdp_capture_bytes() { return (uint32_t)capture_head; }

String osdp_capture_dump() {
  String out;
  out.reserve(capture_head * 2 + capture_frames * 16 + 96);
  out += String("# TheTick OSDP capture: frames=") + String(capture_frames) +
         " dropped=" + String(capture_dropped) +
         (capture_recording ? " recording" : " stopped") + "\n";
  size_t off = 0;
  while (off + CAPTURE_RECORD_HDR <= capture_head) {
    uint16_t len = capture_record_len(off);
    if (off + CAPTURE_RECORD_HDR + len > capture_head) break;
    uint32_t ts = 0;
    uint16_t flags = 0;
    memcpy(&ts, capture_buf + off, sizeof(ts));
    memcpy(&flags, capture_buf + off + 6, sizeof(flags));
    out += String(ts);
    out += (flags & 1) ? " TX " : " RX ";
    const uint8_t *p = capture_buf + off + CAPTURE_RECORD_HDR;
    for (uint16_t i = 0; i < len; i++) {
      out += c2h(p[i] >> 4);
      out += c2h(p[i] & 0xF);
    }
    out += "\n";
    off += CAPTURE_RECORD_HDR + len;
  }
  return out;
}

String osdp_capture_pcap() {
  // Standard pcap; header/record layout mirrors libosdp utils/pcap_gen.c.
  // Linktype 162 = DLT_USER15, the private-use DLT LibOSDP uses for its own
  // OSDP packet traces (OSDP_PCAP_LINK_TYPE), so the two are interchangeable.
  String out;
  out.reserve(24 + capture_head + capture_frames * 16 + 32);
  uint32_t magic = 0xa1b2c3d4;
  uint16_t vmaj = 2, vmin = 4;
  uint32_t zone = 0, sigfigs = 0;
  uint32_t snaplen = osdp_tap::Parser::MAX_FRAME;
  uint32_t linktype = 162;
  out.concat((const uint8_t *)&magic, sizeof(magic));
  out.concat((const uint8_t *)&vmaj, sizeof(vmaj));
  out.concat((const uint8_t *)&vmin, sizeof(vmin));
  out.concat((const uint8_t *)&zone, sizeof(zone));
  out.concat((const uint8_t *)&sigfigs, sizeof(sigfigs));
  out.concat((const uint8_t *)&snaplen, sizeof(snaplen));
  out.concat((const uint8_t *)&linktype, sizeof(linktype));
  size_t off = 0;
  while (off + CAPTURE_RECORD_HDR <= capture_head) {
    uint16_t len = capture_record_len(off);
    if (off + CAPTURE_RECORD_HDR + len > capture_head) break;
    uint32_t ts = 0;
    memcpy(&ts, capture_buf + off, sizeof(ts));
    uint32_t sec = ts / 1000;
    uint32_t usec = (ts % 1000) * 1000;
    uint32_t incl = len, orig = len;
    out.concat((const uint8_t *)&sec, sizeof(sec));
    out.concat((const uint8_t *)&usec, sizeof(usec));
    out.concat((const uint8_t *)&incl, sizeof(incl));
    out.concat((const uint8_t *)&orig, sizeof(orig));
    out.concat(capture_buf + off + CAPTURE_RECORD_HDR, len);
    off += CAPTURE_RECORD_HDR + len;
  }
  return out;
}

void osdp_reset_stats() {
  // Destroy and clear parser storage, including partial and completed frames.
  tap.~Parser();
  memset(static_cast<void *>(&tap), 0, sizeof(tap));
  new (&tap) osdp_tap::Parser();
  evidence = ScopedEvidence();
  tap_rx_nak_sc_cond = tap_rx_nak_sc_unsup = 0;
  tap_tx_nak_sc_cond = tap_tx_nak_sc_unsup = 0;
  cp_online = cp_sc_active = cp_sc_scbkd = cp_status_reply_seen = false;
  cp_offline_events = 0;
  assess_step = ASSESS_IDLE;
  assess_deadline_ms = assess_offline_base = 0;
  assess_status_replied = assess_led_submitted = assess_buzzer_submitted =
      assess_out_submitted = assess_sc_at_start = false;
  if (osdp_scan_running()) {
    scan_stopped = true;
    scan_finish();
  }
  scan_state = SCAN_IDLE;
  scan_stopped = false;
  scan_probed = scan_found = scan_result_count = 0;
  scan_baud_count = scan_baud_index = 0;
  scan_last_baud = 0;
  for (ScanResult &r : scan_results) r = ScanResult();
  osdp_capture_clear();
}

// ---------------------------------------------------------------------------

static void osdp_configure_uart(uint32_t baud) {
  osdp_serial->begin(baud, SERIAL_8N1, osdp_pin_rx, osdp_pin_tx);
  osdp_serial->setMode(UART_MODE_RS485_HALF_DUPLEX);
  osdp_serial->setPins(osdp_pin_rx, osdp_pin_tx, -1, osdp_pin_de);
  osdp_serial->setHwFlowCtrlMode(UART_HW_FLOWCTRL_DISABLE, 122);
}

void osdp_init(void) {
  if (current_tick_mode == tick_mode_osdp_pd ||
      current_tick_mode == tick_mode_osdp_cp) {
    // disable Wiegand interface
    pinMode(wiegand_pin_d0, OUTPUT);
    pinMode(wiegand_pin_d1, OUTPUT);
    digitalWrite(wiegand_pin_d0, HIGH);
    digitalWrite(wiegand_pin_d1, HIGH);

    // configure RS485 transceiver
    pinMode(osdp_pin_de, OUTPUT);
    digitalWrite(osdp_pin_de, LOW);

    pinMode(osdp_pin_re, OUTPUT);
    digitalWrite(osdp_pin_re, LOW);

    pinMode(osdp_pin_tx, OUTPUT);
    digitalWrite(osdp_pin_tx, LOW);

    pinMode(osdp_pin_rx, INPUT);
    digitalWrite(osdp_pin_rx, LOW);

    if(osdp_pin_term != -1) {
      pinMode(osdp_pin_term, OUTPUT);
      digitalWrite(osdp_pin_term, osdp_terminator ? HIGH : LOW);
    }

    // This configuration at the first glance is a bit counterintuitive:
    // - receiver is permanently enabled, as:
    //    - it is used for collision detection
    //    - echo is suppresed by UART hardware
    // - hardware flow in the UART controller is DISABLED, as it doesn't support
    // half-duplex communication
    // - RTS signal is controlled the software UART driver
    // - CTS signal is not used
    // https://docs.espressif.com/projects/esp-idf/en/v5.0/esp32c3/api-reference/peripherals/uart.html#overview-of-rs485-specific-communication-options

    osdp_configure_uart(osdp_baudrate);

    bool has_scbk = parse_hex16(String(osdp_scbk), osdp_scbk_raw);
    if (strlen(osdp_scbk) == 32 && !has_scbk)
      output_debug_string("OSDP: invalid scbk= hex, ignoring");
    bool has_mk = parse_hex16(String(osdp_mk), osdp_mk_raw);
    (void)has_mk;  // used only via explicit KEYSET type-0 submissions

    osdp_security_mode = resolve_security(has_scbk);

    pd_info[0].channel.recv = osdp_serial_recv_func;
    pd_info[0].channel.send = osdp_serial_send_func;
    pd_info[0].baud_rate = osdp_baudrate;
    pd_info[0].address = osdp_address;
    pd_info[0].id.version = 1;
    pd_info[0].id.model = osdp_model;
    pd_info[0].id.vendor_code = (uint32_t)osdp_vendor_code;
    pd_info[0].id.serial_number = (uint32_t)osdp_serial_number;
    pd_info[0].id.firmware_version = (uint32_t)osdp_firmware_version;

    uint32_t flags = 0;
    const uint8_t *scbk_ptr = nullptr;
    switch (osdp_security_mode) {
      case osdp_sec_install:
        flags |= OSDP_FLAG_INSTALL_MODE;
        scbk_ptr = nullptr;
        output_debug_string("OSDP WARNING: install mode -- any CP can provision this PD over the public default key");
        break;
      case osdp_sec_enforce:
        flags |= OSDP_FLAG_ENFORCE_SECURE;
        scbk_ptr = osdp_scbk_raw;
        break;
      case osdp_sec_scbk:
        scbk_ptr = osdp_scbk_raw;
        break;
      case osdp_sec_plaintext:
      default:
        scbk_ptr = nullptr;
        break;
    }
    pd_info[0].flags = (int)flags;
    pd_info[0].scbk = scbk_ptr;

    if (current_tick_mode == tick_mode_osdp_cp) {
      // install is a PD-side concept; as CP it degenerates to plaintext
      pd_info[0].cap = nullptr;
      pd_info[0].id = {};
      pd_info[0].flags = (int)(flags | OSDP_FLAG_ENABLE_NOTIFICATION);
      if (osdp_security_mode == osdp_sec_install) {
        pd_info[0].flags = OSDP_FLAG_ENABLE_NOTIFICATION;
        pd_info[0].scbk = nullptr;
        output_debug_string("OSDP WARNING: security=install has no CP meaning; CP running plaintext");
      }
      cp.logger_init("osdp::cp", OSDP_LOG_DEBUG, discard_osdp_library_log);
      cp.setup(1, pd_info);
      cp.set_event_callback(osdp_cp_event_handler, nullptr);
      output_debug_string("OSDP Control Panel started");
    } else {
      pd.logger_init("osdp::pd", OSDP_LOG_DEBUG, discard_osdp_library_log);
      pd.setup(pd_info);
      pd.set_command_callback(osdp_pd_event_handler, nullptr);
      if (osdp_security_mode == osdp_sec_plaintext && pd.ctx()) {
        // Advertise no secure channel: LibOSDP's default caps enabled
        // AES128 unconditionally, override COMM_SECURITY to 0 so CHLNG /
        // SCRYPT / KEYSET are rejected with NAK SC_UNSUP.
        static const struct osdp_pd_cap no_sc_caps[] = {
            {OSDP_PD_CAP_COMMUNICATION_SECURITY, 0, 0},
            {OSDP_PD_CAP_SENTINEL, 0, 0}};
        osdp_pd_set_capabilities(pd.ctx(), no_sc_caps);
      }
      output_debug_string("OSDP Peripheral Device started");
    }
    osdp_log("osdp-init", String("mode=") + mode_name() +
                              " security=" + security_mode_name(osdp_security_mode) +
                              " addr=" + String(osdp_address) +
                              " baud=" + String(osdp_baudrate));
  } else {
    osdp_disable_transceiver();
  }
}

void osdp_loop(void) {
  static unsigned long last_refresh_ms = 0;
  unsigned long now = millis();
  if (current_tick_mode != tick_mode_osdp_pd &&
      current_tick_mode != tick_mode_osdp_cp) {
    if (osdp_scan_running()) {
      scan_stopped = true;
      scan_finish();
    }
    return;
  }
  bool scanning = osdp_scan_running();
  if (scanning && current_tick_mode != tick_mode_osdp_cp) {
    // The scan is CP-only; abort it if the mode is not CP anymore.
    scan_stopped = true;
    scan_finish();
    scanning = false;
  }
  if (scanning) {
    scan_tick(now);
  } else if (now - last_refresh_ms >= 50) {
    // While scanning, the configured PD context stays idle: the probe
    // context owns the shared UART channel for the duration of the sweep.
    last_refresh_ms = now;
    if (current_tick_mode == tick_mode_osdp_pd) {
      pd.refresh();
    } else if (current_tick_mode == tick_mode_osdp_cp) {
      cp.refresh();
      cp.submit_command(0, nullptr);
    }
  }
  if (pending_comset_apply) {
    pending_comset_apply = false;
    osdp_configure_uart(pending_comset_baud);
    osdp_log("osdp-pd", "UART reconfigured to " + String(pending_comset_baud) + " baud");
  }
  if (!scanning) assess_tick();
}

#else

void osdp_init(void) { osdp_disable_transceiver(); }
void osdp_loop(void) {}

#endif
