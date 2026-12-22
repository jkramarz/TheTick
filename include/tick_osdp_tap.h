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

#ifndef TICK_OSDP_TAP_H
#define TICK_OSDP_TAP_H

// Minimal OSDP frame parser used as a passive tap on the RS-485 channel.
// It only observes bytes that Tick's own UART layer already sees (sent or
// received); it never injects anything. The same parsing/statistics rules
// are mirrored in tools/osdp_dissect.py for offline use -- keep them in sync.
//
// Packet format (IEC 60839-11-5), as implemented by the pinned LibOSDP:
//   [0xFF mark] 0x53 <addr> <len_lo> <len_hi> <ctrl> [secblk] <code> <data>
//   [4B MAC] <CRC-16-ITU seed 0x1D0F | 8-bit checksum>
// <len> is the total packet length excluding the mark byte, including the
// CRC/checksum trailer. addr bit7 is set on PD replies; 0x7F is broadcast.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace osdp_tap {

inline uint16_t crc16_itu_t(uint16_t seed, const uint8_t *src, size_t len) {
  // Transliteration of LibOSDP osdp_compute_crc16() (seed 0x1D0F).
  for (; len > 0; len--) {
    seed = (seed >> 8U) | (seed << 8U);
    seed ^= *src++;
    seed ^= (seed & 0xffU) >> 4U;
    seed ^= seed << 12U;
    seed ^= (seed & 0xffU) << 5U;
  }
  return seed;
}

inline uint8_t checksum8(const uint8_t *src, size_t len) {
  // LibOSDP osdp_compute_checksum(): two's complement of the byte sum.
  uint32_t sum = 0;
  for (size_t i = 0; i < len; i++) sum += src[i];
  return (uint8_t)(0u - (sum & 0xffu));
}

// Command/reply codes the assessment logic cares about (pinned osdp_common.h).
static const uint8_t CODE_POLL = 0x60;
static const uint8_t CODE_ID = 0x61;
static const uint8_t CODE_CAP = 0x62;
static const uint8_t CODE_OUT = 0x68;
static const uint8_t CODE_LED = 0x69;
static const uint8_t CODE_BUZ = 0x6A;
static const uint8_t CODE_TEXT = 0x6B;
static const uint8_t CODE_COMSET = 0x6E;
static const uint8_t CODE_KEYSET = 0x75;
static const uint8_t CODE_CHLNG = 0x76;
static const uint8_t CODE_SCRYPT = 0x77;
static const uint8_t CODE_FILETX = 0x7C;
static const uint8_t CODE_MFG = 0x80;
static const uint8_t CODE_ACK = 0x40;
static const uint8_t CODE_NAK = 0x41;
static const uint8_t CODE_RAW = 0x50;
static const uint8_t CODE_KEYPAD = 0x53;
static const uint8_t CODE_CCRYPT = 0x76;  // same value as CODE_CHLNG, reply dir
static const uint8_t CODE_RMAC_I = 0x78;

static const uint8_t SCS_11 = 0x11;  // CHLNG (CP->PD)
static const uint8_t SCS_12 = 0x12;  // CCRYPT (PD->CP)
static const uint8_t SCS_13 = 0x13;  // SCRYPT (CP->PD)
static const uint8_t SCS_14 = 0x14;  // RMAC_I (PD->CP)
static const uint8_t SCS_17 = 0x17;  // encrypted command data
static const uint8_t SCS_18 = 0x18;  // encrypted reply data

static const uint8_t NAK_SC_UNSUP = 5;
static const uint8_t NAK_SC_COND = 6;

struct FrameInfo {
  uint8_t addr = 0;        // raw address byte (bit7 = PD reply)
  bool broadcast = false;  // (addr & 0x7F) == 0x7F
  bool from_pd = false;    // addr bit7 set
  uint8_t seq = 0;
  bool crc_mode = false;
  bool scb = false;
  uint8_t scb_len = 0;
  uint8_t scb_type = 0;
  uint8_t scb_data0 = 0;  // key-type signal on SCS_11/SCS_13 (0 == SCBK-D)
  bool code_valid = false;
  uint8_t code = 0;
  bool encrypted = false;  // SCS_17/SCS_18 data block present
  bool check_ok = false;
  bool valid = false;     // structural validation, independent of check bytes
  uint16_t total_len = 0;
  uint8_t nak_code = 0;  // data byte when code == NAK
};

struct Stats {
  uint32_t frames_tx = 0;
  uint32_t frames_rx = 0;
  uint32_t bad_check_tx = 0;
  uint32_t bad_check_rx = 0;
  uint32_t plaintext_tx = 0;
  uint32_t plaintext_rx = 0;
  uint32_t checksum_mode_tx = 0;
  uint32_t checksum_mode_rx = 0;
  uint32_t broadcast_tx = 0;
  uint32_t broadcast_rx = 0;
  // Peer (received) observations used for CP-side verdicts.
  bool peer_scbkd_signal = false;    // rx SCS_11/13 with key-type byte 0
  bool peer_keyset_seen = false;     // rx CMD_KEYSET
  bool peer_plaintext_keyset = false;
  bool peer_plaintext_comset = false;
  bool peer_plaintext_out = false;
  bool peer_plaintext_filetx = false;
  uint32_t peer_chlng_seen = 0;
  uint32_t peer_broadcast_cmds = 0;
  // Tick's own (sent) observations used for PD-side verdicts.
  bool own_scbkd_signal = false;     // tx SCS_11/13 with key-type byte 0
  bool own_keyset_sent = false;      // tx CMD_KEYSET (lib auto-provisioning)
  uint16_t tx_by_code[256] = {};
  uint16_t rx_by_code[256] = {};

  void reset() { *this = Stats(); }
};

typedef void (*FrameCb)(void *ctx, bool tick_tx, const FrameInfo &info,
                        const uint8_t *frame, uint16_t len);

class Parser {
 public:
  static const uint16_t MAX_FRAME = 512;

  Parser() { reset_stats(); }

  void reset_stats() {
    stats_.reset();
    for (int d = 0; d < 2; d++) {
      streams_[d].have = 0;
      streams_[d].want = 0;
      streams_[d].in_frame = false;
    }
  }

  const Stats &stats() const { return stats_; }
  Stats &stats() { return stats_; }

  // Feed a chunk of the byte stream. tick_tx=true for bytes Tick transmits.
  void feed(const uint8_t *data, size_t len, bool tick_tx, FrameCb cb,
            void *ctx) {
    Stream &s = streams_[tick_tx ? 1 : 0];
    for (size_t i = 0; i < len; i++) {
      uint8_t b = data[i];
      if (!s.in_frame) {
        if (b == 0x53) {  // SOM
          s.buf[0] = b;
          s.have = 1;
          s.want = 0;
          s.in_frame = true;
        }
        continue;
      }
      if (s.have < MAX_FRAME) s.buf[s.have] = b;
      s.have++;
      if (s.have == 4 && s.want == 0) {
        s.want = (uint16_t)s.buf[2] | ((uint16_t)s.buf[3] << 8);
        if (s.want < 5 || s.want > MAX_FRAME) {
          resync(s);
          continue;
        }
      }
      if (s.want && s.have >= s.want) {
        FrameInfo info;
        decode(s.buf, s.want, info);
        update_stats(info, tick_tx);
        if (cb) cb(ctx, tick_tx, info, s.buf, s.want);
        s.have = 0;
        s.want = 0;
        s.in_frame = false;
      }
    }
  }

 private:
  struct Stream {
    uint8_t buf[MAX_FRAME];
    uint16_t have = 0;
    uint16_t want = 0;
    bool in_frame = false;
  };

  static void resync(Stream &s) {
    // Drop the false SOM, rescan the buffered bytes for a real one.
    uint16_t n = s.have > 1 ? (uint16_t)(s.have - 1) : 0;
    memmove(s.buf, s.buf + 1, n);
    s.have = n;
    s.want = 0;
    s.in_frame = false;
    for (uint16_t i = 0; i < n; i++) {
      if (s.buf[i] == 0x53) {
        memmove(s.buf, s.buf + i, n - i);
        s.have = n - i;
        s.in_frame = true;
        break;
      }
    }
    if (s.have >= 4) {
      s.want = (uint16_t)s.buf[2] | ((uint16_t)s.buf[3] << 8);
      if (s.want < 5 || s.want > MAX_FRAME) {
        s.have = 0;
        s.want = 0;
        s.in_frame = false;
      }
    }
  }

  static void decode(const uint8_t *f, uint16_t len, FrameInfo &info) {
    info.total_len = len;
    info.addr = f[1];
    info.broadcast = (f[1] & 0x7F) == 0x7F;
    info.from_pd = (f[1] & 0x80) != 0;
    uint8_t ctrl = f[4];
    info.seq = ctrl & 0x03;
    info.crc_mode = (ctrl & 0x04) != 0;
    info.scb = (ctrl & 0x08) != 0;
    uint16_t trailer = info.crc_mode ? 2 : 1;
    if (len < 5 + trailer + 1) return;
    if (info.crc_mode) {
      uint16_t cur = (uint16_t)f[len - 2] | ((uint16_t)f[len - 1] << 8);
      info.check_ok = crc16_itu_t(0x1D0F, f, len - 2) == cur;
    } else {
      info.check_ok = checksum8(f, len - 1) == f[len - 1];
    }
    uint16_t off = 5;
    if (info.scb) {
      if (len - trailer < 7) return;
      info.scb_len = f[5];
      info.scb_type = f[6];
      if (info.scb_len < 2 || 5 + info.scb_len >= len - trailer) return;
      if (info.scb_len >= 3) info.scb_data0 = f[7];
      info.encrypted = (info.scb_type == SCS_17 || info.scb_type == SCS_18);
      off = (uint16_t)(5 + info.scb_len);
      if (info.scb_type < 0x11 || info.scb_type > 0x18 ||
          ((info.scb_type == SCS_11 || info.scb_type == SCS_13) && info.scb_len < 3) ||
          (info.scb_type >= 0x15 && off + 5 > len - trailer) ||
          ((info.scb_type == 0x11 || info.scb_type == 0x13 ||
            info.scb_type == 0x15 || info.scb_type == 0x17) && info.from_pd) ||
          ((info.scb_type == 0x12 || info.scb_type == 0x14 ||
            info.scb_type == 0x16 || info.scb_type == 0x18) && !info.from_pd))
        return;
    }
    if (off < len - trailer) {
      info.valid = true;
      info.code_valid = true;
      info.code = f[off];
      uint16_t data_len = len - trailer - off - 1;
      if ((!info.scb && !info.from_pd &&
           ((info.code == CODE_OUT && data_len < 4) ||
            (info.code == CODE_COMSET && data_len < 5) ||
            (info.code == CODE_KEYSET && data_len < 18))) ||
          (info.scb_type == SCS_11 &&
           (info.code != CODE_CHLNG || data_len != 8)) ||
          (info.scb_type == SCS_13 &&
           (info.code != CODE_SCRYPT || data_len != 16))) {
        info.valid = false;
        info.code_valid = false;
        return;
      }
      if (info.code == CODE_NAK && off + 1 < len - trailer)
        info.nak_code = f[off + 1];
    }
  }

  void update_stats(const FrameInfo &info, bool tick_tx) {
    Stats &st = stats_;
    if (tick_tx) {
      st.frames_tx++;
      if (!info.check_ok) st.bad_check_tx++;
    } else {
      st.frames_rx++;
      if (!info.check_ok) st.bad_check_rx++;
    }
    if (!info.check_ok || !info.valid) return;
    if (tick_tx) {
      if (!info.scb) st.plaintext_tx++;
      if (!info.crc_mode) st.checksum_mode_tx++;
      if (info.broadcast) st.broadcast_tx++;
      if (info.code_valid) st.tx_by_code[info.code]++;
      if (!info.from_pd && info.scb && info.scb_len >= 3 &&
          ((info.scb_type == SCS_11 && info.code == CODE_CHLNG) ||
           (info.scb_type == SCS_13 && info.code == CODE_SCRYPT)) &&
          info.scb_data0 == 0)
        st.own_scbkd_signal = true;
      if (!info.from_pd && info.code_valid && info.code == CODE_KEYSET) st.own_keyset_sent = true;
    } else {
      if (!info.scb) st.plaintext_rx++;
      if (!info.crc_mode) st.checksum_mode_rx++;
      if (info.broadcast) st.broadcast_rx++;
      if (info.code_valid) st.rx_by_code[info.code]++;
      if (!info.from_pd && info.scb && info.scb_len >= 3 &&
          ((info.scb_type == SCS_11 && info.code == CODE_CHLNG) ||
           (info.scb_type == SCS_13 && info.code == CODE_SCRYPT)) &&
          info.scb_data0 == 0)
        st.peer_scbkd_signal = true;
      if (!info.from_pd && info.code_valid && info.scb_type == SCS_11 && info.code == CODE_CHLNG) st.peer_chlng_seen++;
      if (!info.from_pd && info.code_valid && info.code == CODE_KEYSET) {
        st.peer_keyset_seen = true;
        if (!info.scb) st.peer_plaintext_keyset = true;
      }
      if (!info.from_pd && info.code_valid && info.code == CODE_COMSET && !info.scb)
        st.peer_plaintext_comset = true;
      if (!info.from_pd && info.code_valid && info.code == CODE_OUT && !info.scb)
        st.peer_plaintext_out = true;
      if (!info.from_pd && info.code_valid && info.code == CODE_FILETX && !info.scb)
        st.peer_plaintext_filetx = true;
      if (!info.from_pd && info.broadcast && info.code_valid) st.peer_broadcast_cmds++;
    }
  }

  Stream streams_[2];
  Stats stats_;
};

}  // namespace osdp_tap

#endif
