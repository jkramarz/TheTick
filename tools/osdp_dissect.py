#!/usr/bin/env python3
"""Offline OSDP capture dissector / assessor for The Tick.

Input formats:
  * The Tick capture lines: ``<millis> <TX|RX> <hexbytes>`` (TX = Tick sent)
  * A plain hex file (whitespace separated bytes) with ``--direction TX|RX``
    giving the direction of the whole stream relative to The Tick.

Outputs a frame listing, statistics and PASS/WARN/FAIL verdicts for the
common OSDP attacks (plaintext downgrade, SCBK-D/install mode, plaintext
sensitive commands, broadcast abuse, checksum downgrade, bad check bytes).
``--write-pcap`` exports frames verbatim to a standard pcap (linktype 162 =
DLT_USER15, the private-use DLT LibOSDP uses for OSDP traces). Verbatim
export is a research-tool feature: if secrets are on the wire they are in the
file -- handle pcap output as sensitive. Stdout/stderr stay metadata-only.
With ``--scbk-stdin`` an SCBK can be supplied on standard input for offline
MAC verification.

Frame/checksum rules mirror include/tick_osdp_tap.h and the pinned LibOSDP
(osdp_phy.c / osdp_sc.c). Keep them in sync.
"""

import argparse
import json
import struct
import sys

SOM = 0x53
MAX_FRAME = 512

CMD_NAMES = {
    0x60: "POLL", 0x61: "ID", 0x62: "CAP", 0x63: "DIAG", 0x64: "LSTAT",
    0x65: "ISTAT", 0x66: "OSTAT", 0x67: "RSTAT", 0x68: "OUT", 0x69: "LED",
    0x6A: "BUZ", 0x6B: "TEXT", 0x6C: "RMODE", 0x6D: "TDSET", 0x6E: "COMSET",
    0x73: "BIOREAD", 0x74: "BIOMATCH", 0x75: "KEYSET", 0x76: "CHLNG",
    0x77: "SCRYPT", 0x7B: "ACURXSIZE", 0x7C: "FILETX", 0x80: "MFG",
    0xA1: "XWR", 0xA2: "ABORT", 0xA7: "KEEPACTIVE",
}
REPLY_NAMES = {
    0x40: "ACK", 0x41: "NAK", 0x45: "PDID", 0x46: "PDCAP", 0x48: "LSTATR",
    0x49: "ISTATR", 0x4A: "OSTATR", 0x4B: "RSTATR", 0x50: "RAW",
    0x51: "FMT", 0x53: "KEYPAD", 0x54: "COM", 0x57: "BIOREADR",
    0x58: "BIOMATCHR", 0x76: "CCRYPT", 0x78: "RMAC_I", 0x79: "BUSY",
    0x7A: "FTSTAT", 0x80: "PIVDATAR", 0x81: "GENAUTHR", 0x82: "CRAUTHR",
    0x83: "MFGSTATR", 0x84: "MFGERRR", 0x90: "MFGREP", 0xB1: "XRD",
}
SCBK_DEFAULT = bytes(range(0x30, 0x40))  # "0123456789:;<=>?"
SENSITIVE_CODES = {0x68: "OUT", 0x6E: "COMSET", 0x75: "KEYSET", 0x7C: "FILETX"}


def crc16_itu_t(seed, data):
    """LibOSDP crc16_itu_t (poly 0x1021, non-reflected)."""
    for b in data:
        seed = ((seed >> 8) | (seed << 8)) & 0xFFFF
        seed ^= b
        seed ^= (seed & 0xFF) >> 4
        seed ^= (seed << 12) & 0xFFFF
        seed ^= (seed & 0xFF) << 5
        seed &= 0xFFFF
    return seed


def crc16(data):
    return crc16_itu_t(0x1D0F, data)


def checksum8(data):
    return (-sum(data)) & 0xFF


def code_name(code, from_pd):
    table = REPLY_NAMES if from_pd else CMD_NAMES
    return table.get(code, "0x%02X" % code)


class Frame:
    __slots__ = ("tick_tx", "ts_ms", "addr", "seq", "crc_mode", "scb",
                 "scb_len", "scb_type", "scb_data0", "code", "data",
                 "check_ok", "valid", "raw", "decrypted", "mac_ok", "session_id")

    @property
    def broadcast(self):
        return (self.addr & 0x7F) == 0x7F

    @property
    def from_pd(self):
        return bool(self.addr & 0x80)

    @property
    def encrypted(self):
        return self.scb_type in (0x17, 0x18)

    def describe(self):
        parts = ["%s %s addr=0x%02X seq=%d %s %s" % (
            "TX" if self.tick_tx else "RX",
            "PD->" if self.from_pd else "CP->",
            self.addr & 0x7F, self.seq,
            "CRC" if self.crc_mode else "CKSUM",
            "SCB(0x%02X%s)" % (self.scb_type,
                                " data=0x%02X" % self.scb_data0
                                if self.scb_type in (0x11, 0x13) and self.scb_len >= 3
                                else "") if self.scb else "plain")]
        if self.code is not None:
            parts.append("code=%s(0x%02X)" % (code_name(self.code, self.from_pd), self.code))
        if not self.check_ok:
            parts.append("BAD-CHECK")
        if self.mac_ok is False:
            parts.append("BAD-MAC")
        if not self.valid:
            parts.append("MALFORMED")
        return " ".join(parts)


def parse_stream(data, tick_tx, ts_ms=0):
    """Parse one direction's byte stream into Frame list (resync on garbage)."""
    frames = []
    i = 0
    n = len(data)
    while i < n:
        if data[i] != SOM:
            i += 1
            continue
        if i + 4 > n:
            break
        total = data[i + 2] | (data[i + 3] << 8)
        if total < 5 or total > MAX_FRAME:
            i += 1
            continue
        if i + total > n:
            break
        raw = bytes(data[i:i + total])
        frames.append(decode_frame(raw, tick_tx, ts_ms))
        i += total
    return frames


def decode_frame(raw, tick_tx, ts_ms=0):
    f = Frame()
    f.raw = raw
    f.tick_tx = tick_tx
    f.ts_ms = ts_ms
    f.addr = raw[1]
    ctrl = raw[4]
    f.seq = ctrl & 0x03
    f.crc_mode = bool(ctrl & 0x04)
    f.scb = bool(ctrl & 0x08)
    f.scb_len = f.scb_type = f.scb_data0 = 0
    trailer = 2 if f.crc_mode else 1
    f.valid = False
    f.decrypted = None
    f.mac_ok = None
    f.session_id = None
    if f.crc_mode:
        cur = raw[-2] | (raw[-1] << 8)
        f.check_ok = crc16(raw[:-2]) == cur
    else:
        f.check_ok = checksum8(raw[:-1]) == raw[-1]
    off = 5
    if f.scb:
        if len(raw) - trailer < 7:
            f.code = None
            f.data = b""
            return f
        f.scb_len = raw[5]
        f.scb_type = raw[6]
        if f.scb_len < 2 or 5 + f.scb_len >= len(raw) - trailer:
            f.code = None
            f.data = b""
            return f
        if f.scb_len >= 3:
            f.scb_data0 = raw[7]
        off = 5 + f.scb_len
    f.code = raw[off] if off < len(raw) - trailer else None
    if f.scb and (f.scb_type not in range(0x11, 0x19) or
                  (f.scb_type in (0x11, 0x13) and f.scb_len < 3) or
                  (f.scb_type >= 0x15 and off + 5 > len(raw) - trailer) or
                  (f.scb_type in (0x11, 0x13, 0x15, 0x17) and f.from_pd) or
                  (f.scb_type in (0x12, 0x14, 0x16, 0x18) and not f.from_pd)):
        f.data = b""
        return f
    end = len(raw) - trailer - (4 if (f.scb and f.scb_type >= 0x15) else 0)
    f.data = raw[off + 1:end] if f.code is not None and end > off + 1 else b""
    f.valid = f.code is not None
    if not f.scb and not f.from_pd and f.code in (0x68, 0x6E, 0x75):
        f.valid = len(f.data) >= {0x68: 4, 0x6E: 5, 0x75: 18}[f.code]
    if f.scb_type == 0x11 and (f.code != 0x76 or len(f.data) != 8):
        f.valid = False
    if f.scb_type == 0x13 and (f.code != 0x77 or len(f.data) != 16):
        f.valid = False
    return f


def read_capture_lines(path):
    """Yield (ts_ms, tick_tx, frame_bytes) from Tick capture lines or hex."""
    frames = []
    with open(path) as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 3 and parts[1] in ("TX", "RX"):
                try:
                    ts = int(parts[0])
                    blob = bytes.fromhex(parts[2])
                except ValueError:
                    continue
                frames.extend(parse_stream(blob, parts[1] == "TX", ts))
            elif parts:
                # bare hex token(s): caller groups by direction if needed
                try:
                    blob = bytes.fromhex("".join(parts))
                except ValueError:
                    continue
                frames.append(("RAW", blob))
    return frames


# ---------------- secure channel (offline decryption) ----------------

def _aes_ecb_encrypt(key, block):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block) + enc.finalize()


def _aes_cbc_decrypt(key, iv, data):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


SCBK_DEFAULT_KEY = SCBK_DEFAULT


class Session:
    """Mirrors LibOSDP osdp_sc.c session-key / MAC-chain derivation."""

    def __init__(self, scbk):
        self.scbk = scbk
        self.cp_random = None
        self.s_enc = self.s_mac1 = self.s_mac2 = None
        self.c_mac = bytes(16)
        self.r_mac = bytes(16)
        self.stage = 0
        self.session_id = 0
        self.cp_tick_tx = None

    def _derive(self, use_default):
        key = SCBK_DEFAULT_KEY if use_default else self.scbk
        if key is None or self.cp_random is None:
            return False
        def block(b1):
            b = bytearray(16)
            b[0] = 0x01
            b[1] = b1
            b[2:8] = self.cp_random[:6]
            return _aes_ecb_encrypt(key, bytes(b))
        self.s_enc = block(0x82)
        self.s_mac1 = block(0x01)
        self.s_mac2 = block(0x02)
        return True

    def process(self, frame):
        """Feed a frame; sets frame.decrypted / frame.mac_ok when SC applies."""
        if not frame.check_ok or not frame.valid:
            self.stage = 0
            return
        if not frame.scb:
            self.stage = 0
            return
        # handshake ------------------------------------------------------
        if frame.scb_type == 0x11 and frame.code == 0x76:  # CHLNG
            self.session_id += 1
            self.stage = 1 if len(frame.data) == 8 else 0
            self.cp_tick_tx = frame.tick_tx
            self.cp_random = frame.data[:8]
            self.c_mac = bytes(16)
            self.r_mac = bytes(16)
            if not self._derive(frame.scb_data0 == 0 and frame.scb_len >= 3):
                self.s_enc = None
            return
        if self.cp_tick_tx is None or frame.tick_tx != (not self.cp_tick_tx if frame.from_pd else self.cp_tick_tx):
            self.stage = 0
            return
        if self.s_enc is None:
            return
        if frame.scb_type == 0x12 and frame.code == 0x76 and self.stage == 1 and len(frame.data) >= 16:
            self.stage = 2
            return
        if frame.scb_type == 0x13 and frame.code == 0x77 and self.stage == 2 and len(frame.data) == 16:
            self.stage = 3
            return
        if frame.code == 0x78 and frame.scb_type == 0x14:  # RMAC_I
            if self.stage == 3 and len(frame.data) == 16:
                self.r_mac = frame.data[:16]
                self.stage = 4
            else:
                self.stage = 0
            return
        # data frames ------------------------------------------------------
        raw = frame.raw
        trailer = 2 if frame.crc_mode else 1
        header_len = 5 + (frame.scb_len if frame.scb else 0)
        if frame.scb_type < 0x15 or self.stage < 4:
            self.stage = 0
            return
        payload_end = len(raw) - trailer - 4  # strip MAC (4B) + trailer
        body = raw[:payload_end]
        mac_wire = raw[payload_end:payload_end + 4]
        is_cmd = not frame.from_pd  # CP->PD command
        chain = self.r_mac if is_cmd else self.c_mac
        mac_block, new_chain = self._mac(chain, body)
        frame.mac_ok = mac_block[:4] == mac_wire
        if not frame.mac_ok:
            self.stage = 0
            return
        frame.session_id = self.session_id
        if is_cmd:
            self.c_mac = new_chain
        else:
            self.r_mac = new_chain
        if frame.encrypted:
            iv = bytes((~b) & 0xFF for b in chain)
            enc_data = raw[header_len + 1:payload_end]
            if len(enc_data) % 16 == 0 and enc_data:
                plain = _aes_cbc_decrypt(self.s_enc, iv, enc_data)
                # strip zero padding + 0x80 EOM marker (osdp_decrypt_data)
                cut = len(plain) - 1
                while cut > 0 and plain[cut] == 0:
                    cut -= 1
                if plain[cut] == 0x80:
                    frame.decrypted = plain[:cut]

    def _mac(self, chain, data):
        buf = bytearray(data)
        if len(buf) % 16 != 0:
            pad_len = (len(buf) + 15) // 16 * 16
            buf.extend(b"\x00" * (pad_len - len(buf)))
            buf[len(data)] = 0x80
        else:
            pad_len = len(buf)
        iv = chain
        if pad_len > 16:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            enc = Cipher(algorithms.AES(self.s_mac1), modes.CBC(iv)).encryptor()
            head = enc.update(bytes(buf[:pad_len - 16])) + enc.finalize()
            buf[:pad_len - 16] = head
            iv = bytes(buf[pad_len - 32:pad_len - 16])
        mac_block = _aes_ecb_encrypt(self.s_mac2, bytes(buf[pad_len - 16:pad_len]))
        # osdp_compute_mac encrypts the last block in CBC with iv2 via
        # AES-CBC (equivalent to ECB over block^iv for a single block):
        mac_block = _aes_ecb_encrypt(
            self.s_mac2,
            bytes(a ^ b for a, b in zip(buf[pad_len - 16:pad_len], iv))
            if pad_len > 16 else
            bytes(a ^ b for a, b in zip(buf[pad_len - 16:pad_len], chain)))
        return mac_block, mac_block


# ---------------- verdicts ----------------

def assess(frames):
    stats = {
        "frames": len(frames),
        "plaintext_frames": 0, "sc_frames": 0, "checksum_frames": 0,
        "bad_check": 0, "broadcast_frames": 0,
        "scbkd_attempts": 0, "handshake_frames": 0,
        "plaintext_sensitive": [], "broadcast_codes": [],
        "plaintext_raw_replies": 0, "nak_sc_unsup": 0, "nak_sc_cond": 0,
        "keyset_frames": 0, "encrypted_frames": 0, "mac_failures": 0,
        "addresses_seen": set(),
        "malformed": 0,
    }
    pending = {}
    protected = {}
    paired = []
    for f in frames:
        if not f.check_ok:
            stats["bad_check"] += 1
        if not f.valid:
            stats["malformed"] += 1
        if not f.check_ok or not f.valid:
            pending.pop(f.addr & 0x7F, None)
            protected.pop(f.addr & 0x7F, None)
            continue
        addr = f.addr & 0x7F
        stats["addresses_seen"].add(addr)
        if not f.from_pd:
            pending.pop(addr, None)
            protected.pop(addr, None)
            if not f.scb and not f.broadcast and f.code in SENSITIVE_CODES:
                pending[addr] = f
        elif addr in pending:
            cmd = pending.pop(addr)
            if f.tick_tx != cmd.tick_tx and f.seq == cmd.seq and not f.scb and f.code in (0x40, 0x41):
                paired.append((cmd, f))
        if f.scb_type == 0x11 and not f.from_pd:
            protected.pop(addr, None)
        if f.mac_ok is True and f.session_id is not None:
            if not f.from_pd:
                protected[addr] = f
            elif addr in protected:
                cmd = protected.pop(addr)
                if cmd.session_id == f.session_id and cmd.seq == f.seq and cmd.tick_tx != f.tick_tx:
                    paired.append((cmd, f))
        if not f.crc_mode:
            stats["checksum_frames"] += 1
        if f.broadcast:
            stats["broadcast_frames"] += 1
            if f.code is not None:
                stats["broadcast_codes"].append(code_name(f.code, f.from_pd))
        if f.scb:
            stats["sc_frames"] += 1
            if not f.from_pd and ((f.scb_type == 0x11 and f.code == 0x76) or
                                  (f.scb_type == 0x13 and f.code == 0x77)):
                stats["handshake_frames"] += 1
                if f.scb_len >= 3 and f.scb_data0 == 0:
                    stats["scbkd_attempts"] += 1
        else:
            stats["plaintext_frames"] += 1
            if not f.from_pd and f.code in SENSITIVE_CODES:
                stats["plaintext_sensitive"].append(
                    "%s@0x%02X" % (SENSITIVE_CODES[f.code], f.addr & 0x7F))
            if f.from_pd and f.code == 0x50:
                stats["plaintext_raw_replies"] += 1
        if f.code == 0x75 and not f.from_pd:
            stats["keyset_frames"] += 1
        if f.encrypted:
            stats["encrypted_frames"] += 1
        if f.mac_ok is False:
            stats["mac_failures"] += 1
        if f.from_pd and f.code == 0x41 and f.data:
            if f.data[0] == 5:
                stats["nak_sc_unsup"] += 1
            elif f.data[0] == 6:
                stats["nak_sc_cond"] += 1
    stats["addresses_seen"] = sorted(stats["addresses_seen"])

    verdicts = []

    def add(level, check, detail):
        verdicts.append({"level": level, "check": check, "detail": detail})

    if stats["scbkd_attempts"]:
        add("WARN", "scbkd_install_mode",
            "CP signalled SCBK-D %d time(s); acceptance is inconclusive"
            % stats["scbkd_attempts"])
    if stats["plaintext_sensitive"]:
        add("FAIL", "plaintext_sensitive_commands",
            "sensitive commands sent without secure channel: %s"
            % ", ".join(sorted(set(stats["plaintext_sensitive"]))))
    if stats["plaintext_raw_replies"]:
        add("WARN", "plaintext_credential_replies",
            "%d credential reply(ies) in plaintext: replayable/injectable "
            "if the CP accepts them" % stats["plaintext_raw_replies"])
    if stats["broadcast_frames"]:
        add("WARN", "broadcast_traffic",
            "%d broadcast frame(s): %s" % (stats["broadcast_frames"],
                                           ", ".join(sorted(set(stats["broadcast_codes"]))) or "-"))
    if stats["checksum_frames"] and stats["frames"] - stats["checksum_frames"]:
        add("WARN", "mixed_check_modes",
            "%d frame(s) used 8-bit checksum alongside CRC frames"
            % stats["checksum_frames"])
    if stats["bad_check"]:
        add("WARN", "bad_check_bytes",
            "%d frame(s) failed CRC/checksum validation (line errors or "
             "tampering)" % stats["bad_check"])
    if stats["malformed"]:
        add("WARN", "malformed_frames", "%d malformed frame(s) excluded" % stats["malformed"])
    if stats["mac_failures"]:
        add("WARN", "secure_channel_mac_failures",
            "%d SC frame(s) failed MAC verification with supplied key/session; "
            "wrong key, missing traffic or corruption are possible" % stats["mac_failures"])
    if stats["keyset_frames"]:
        add("WARN", "keyset_observed",
            "%d KEYSET frame(s) carried on the bus (verify authorisation "
            "and that provisioning was intended)" % stats["keyset_frames"])
    for cmd, reply in paired:
        addr = cmd.addr & 0x7F
        if cmd.mac_ok is True:
            add("PASS", "secure_channel_used",
                "address 0x%02X session %d: MAC-verified command and reply; "
                "does not establish default-key refusal" % (addr, cmd.session_id))
        else:
            add("FAIL" if reply.code == 0x40 else "INFO",
                "pd_plaintext_command_response",
                "address 0x%02X: %s to observed plaintext %s; only this command is assessed"
                % (addr, "ACK" if reply.code == 0x40 else "NAK",
                   code_name(cmd.code, False)))
    if not any(v["check"] == "secure_channel_used" for v in verdicts):
        add("INCONCLUSIVE", "secure_channel_used",
            "no correlated MAC-verified protected command and reply")
    return stats, verdicts


PCAP_LINK_TYPE = 162  # DLT_USER15: LibOSDP's OSDP_PCAP_LINK_TYPE (private-use range)


def write_pcap(frames, path):
    """Write frames verbatim to a standard pcap file.

    Research-tool policy: captured payloads (including key material and
    credentials, if they were on the wire) are exported as-is -- treat the
    file as sensitive. pcap carries frame bytes only; TX/RX direction lives
    in the Tick text capture format. Header layout mirrors libosdp's
    utils/pcap_gen.c so Tick captures and LibOSDP traces interoperate.
    """
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, MAX_FRAME,
                             PCAP_LINK_TYPE))
        for f in frames:
            ts = f.ts_ms or 0
            fh.write(struct.pack("<IIII", ts // 1000, (ts % 1000) * 1000,
                                 len(f.raw), len(f.raw)))
            fh.write(f.raw)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture", help="Tick capture lines file or hex stream")
    ap.add_argument("--direction", choices=("TX", "RX"), default="RX",
                    help="direction for bare-hex input streams")
    ap.add_argument("--scbk-stdin", action="store_true",
                    help="read 32 hex characters from standard input (not echoed when piped)")
    ap.add_argument("--write-pcap",
                    help="also write frames verbatim to this pcap file "
                         "(linktype 162; may contain secrets)")
    ap.add_argument("--json", action="store_true", help="emit JSON only")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)
    if args.scbk_stdin and sys.stdin.isatty():
        ap.error("--scbk-stdin requires a non-interactive secure pipe")

    items = read_capture_lines(args.capture)
    frames = []
    for item in items:
        if isinstance(item, tuple) and item[0] == "RAW":
            frames.extend(parse_stream(item[1], args.direction == "TX"))
        else:
            frames.append(item)
    # read_capture_lines already returns Frame objects for line input

    sessions = {}
    if args.scbk_stdin:
        try:
            scbk = bytes.fromhex(sys.stdin.readline().strip())
        except ValueError:
            ap.error("invalid SCBK input")
        if len(scbk) != 16:
            ap.error("SCBK must be 16 bytes (32 hex chars)")
        for f in frames:
            key = f.addr & 0x7F
            sessions.setdefault(key, Session(scbk)).process(f)

    if args.write_pcap:
        write_pcap(frames, args.write_pcap)
        if not args.quiet:
            print("wrote %d frame(s) to %s (verbatim -- handle as sensitive)"
                  % (len(frames), args.write_pcap))

    stats, verdicts = assess(frames)
    result = {"stats": {k: v for k, v in stats.items()}, "verdicts": verdicts,
              "frames": [f.describe() for f in frames]}

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if not args.quiet:
            for line in result["frames"]:
                print(line)
        print("--- statistics ---")
        for k, v in stats.items():
            print("%s: %s" % (k, v))
        print("--- verdicts ---")
        for v in verdicts:
            print("[%s] %s: %s" % (v["level"], v["check"], v["detail"]))
        if not verdicts:
            print("(no findings)")
    return 1 if any(v["level"] == "FAIL" for v in verdicts) else 0


if __name__ == "__main__":
    sys.exit(main())
