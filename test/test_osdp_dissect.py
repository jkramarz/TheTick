"""Tests for tools/osdp_dissect.py (stdlib unittest, no hardware needed).

Run:  python -m unittest test.test_osdp_dissect -v   (from repo root)
  or: python test/test_osdp_dissect.py
"""

import os
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from osdp_dissect import (Session, assess, checksum8, crc16, parse_stream)


def crc_bitwise_ref(data, init=0x1D0F):
    """Independent bitwise CRC-16/CCITT reference (poly 0x1021)."""
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def build_frame(addr, code, data=b"", scb_type=None, scb_data0=None,
                crc=True, seq=1, mark=True):
    """Build a wire frame (no MAC/encryption; for SC frames see sc_* below)."""
    ctrl = (seq & 0x03) | (0x04 if crc else 0) | (0x08 if scb_type is not None else 0)
    body = bytearray([0x53, addr, 0, 0, ctrl])
    if scb_type is not None:
        if scb_data0 is not None:
            body += bytes([3, scb_type, scb_data0])
        else:
            body += bytes([2, scb_type])
    body.append(code)
    body += data
    if crc:
        total = len(body) + 2
        body[2], body[3] = total & 0xFF, (total >> 8) & 0xFF
        c = crc16(bytes(body))
        body += bytes([c & 0xFF, (c >> 8) & 0xFF])
    else:
        total = len(body) + 1
        body[2], body[3] = total & 0xFF, (total >> 8) & 0xFF
        body.append(checksum8(bytes(body)))
    return (b"\xff" + bytes(body)) if mark else bytes(body)


def aes_ecb_encrypt(key, block):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def aes_cbc_encrypt(key, iv, data):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(data) + e.finalize()


def sc_mac(s_mac1, s_mac2, chain, packet_without_mac):
    """LibOSDP osdp_compute_mac(), encryptor side."""
    buf = bytearray(packet_without_mac)
    if len(buf) % 16:
        pad_len = (len(buf) + 15) // 16 * 16
        buf.extend(b"\x00" * (pad_len - len(buf)))
        buf[len(packet_without_mac)] = 0x80
    else:
        pad_len = len(buf)
    iv = chain
    if pad_len > 16:
        head = aes_cbc_encrypt(s_mac1, iv, bytes(buf[:pad_len - 16]))
        buf[:pad_len - 16] = head
        iv = bytes(buf[pad_len - 32:pad_len - 16])
    last = bytes(a ^ b for a, b in zip(buf[pad_len - 16:pad_len], iv))
    mac = aes_ecb_encrypt(s_mac2, last)
    return mac


SCBK = bytes.fromhex("00112233445566778899aabbccddeeff")
CP_RANDOM = bytes.fromhex("0102030405060708")
PD_RANDOM = bytes.fromhex("1112131415161718")
PD_UID = bytes.fromhex("aabbccddeeff0011")


def sc_session_frames():
    """CHLNG/CCRYPT/SCRYPT/RMAC_I + encrypted LED (CP->PD) + MAC'd ACK (PD->CP)."""
    def keys(key):
        def blk(b1):
            b = bytearray(16)
            b[0], b[1] = 0x01, b1
            b[2:8] = CP_RANDOM[:6]
            return aes_ecb_encrypt(key, bytes(b))
        return blk(0x82), blk(0x01), blk(0x02)

    s_enc, s_mac1, s_mac2 = keys(SCBK)
    cp_cryptogram = aes_ecb_encrypt(s_enc, PD_RANDOM + CP_RANDOM)
    rmac_i = aes_ecb_encrypt(s_mac2, aes_ecb_encrypt(s_mac1, cp_cryptogram))

    frames = [
        build_frame(0x05, 0x76, CP_RANDOM, scb_type=0x11, scb_data0=1, seq=0),
        build_frame(0x85, 0x76, PD_UID + PD_RANDOM, scb_type=0x12, seq=0),
        build_frame(0x05, 0x77, cp_cryptogram, scb_type=0x13, scb_data0=1, seq=0),
        build_frame(0x85, 0x78, rmac_i, scb_type=0x14, seq=0),
    ]

    # Encrypted LED command (SCS_17): IV = ~r_mac (== rmac_i here)
    led_data = bytes([0, 0, 2, 5, 0, 2, 0, 0, 0, 0])  # reader/led/temp...
    plain = led_data + b"\x80"
    plain += b"\x00" * ((16 - len(plain) % 16) % 16)
    iv = bytes((~b) & 0xFF for b in rmac_i)
    enc_data = aes_cbc_encrypt(s_enc, iv, plain)
    ctrl = 1 | 0x04 | 0x08
    body = bytearray([0x53, 0x05, 0, 0, ctrl, 2, 0x17, 0x69]) + enc_data
    c_mac = sc_mac(s_mac1, s_mac2, rmac_i, bytes(body))
    total = len(body) + 4 + 2
    body[2], body[3] = total & 0xFF, (total >> 8) & 0xFF
    # length field is written before MAC in the lib; rebuild MAC over final header
    c_mac = sc_mac(s_mac1, s_mac2, rmac_i, bytes(body))
    body += c_mac[:4]
    c = crc16(bytes(body))
    body += bytes([c & 0xFF, (c >> 8) & 0xFF])
    frames.append(b"\xff" + bytes(body))

    # MAC-only ACK reply (SCS_16): chain = c_mac from the command
    ctrl = 1 | 0x04 | 0x08
    body = bytearray([0x53, 0x85, 0, 0, ctrl, 2, 0x18, 0x40])
    total = len(body) + 4 + 2
    body[2], body[3] = total & 0xFF, (total >> 8) & 0xFF
    r_mac_new = sc_mac(s_mac1, s_mac2, c_mac, bytes(body))
    body += r_mac_new[:4]
    c = crc16(bytes(body))
    body += bytes([c & 0xFF, (c >> 8) & 0xFF])
    frames.append(b"\xff" + bytes(body))
    return frames, led_data


class TestChecksums(unittest.TestCase):
    def test_crc_known_answer(self):
        # CRC-16/AUG-CCITT check value for "123456789" (init 0x1D0F)
        self.assertEqual(crc16(b"123456789"), 0xE5CC)
        self.assertEqual(crc16(b"123456789"), crc_bitwise_ref(b"123456789"))

    def test_crc_matches_bitwise_ref_on_frames(self):
        payload = bytes([0x53, 0x01, 0x08, 0x00, 0x04, 0x60])
        self.assertEqual(crc16(payload), crc_bitwise_ref(payload))

    def test_checksum8(self):
        body = bytes([0x53, 0x01, 0x09, 0x00, 0x00, 0x60])
        framed = body + bytes([checksum8(body)])
        self.assertEqual(sum(framed) & 0xFF, 0)


class TestParsing(unittest.TestCase):
    def test_plaintext_poll_and_ack(self):
        stream = build_frame(0x05, 0x60) + build_frame(0x85, 0x40)
        frames = parse_stream(stream, tick_tx=True)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0].code, 0x60)
        self.assertTrue(frames[0].check_ok)
        self.assertTrue(frames[1].from_pd)
        self.assertEqual(frames[1].code, 0x40)

    def test_garbage_and_mark_resync(self):
        stream = b"\x00\xffgarbage" + build_frame(0x05, 0x61) + b"\xff\xff" + \
            build_frame(0x85, 0x45, b"\x01\x02\x03")
        frames = parse_stream(stream, tick_tx=False)
        self.assertEqual([f.code for f in frames], [0x61, 0x45])

    def test_bad_crc_flagged(self):
        good = bytearray(build_frame(0x05, 0x60))
        good[-1] ^= 0xFF
        frames = parse_stream(bytes(good), tick_tx=True)
        self.assertEqual(len(frames), 1)
        self.assertFalse(frames[0].check_ok)

    def test_checksum_mode_frame(self):
        frames = parse_stream(build_frame(0x05, 0x60, crc=False), tick_tx=True)
        self.assertEqual(len(frames), 1)
        self.assertTrue(frames[0].check_ok)
        self.assertFalse(frames[0].crc_mode)

    def test_truncated_tail_ignored(self):
        stream = build_frame(0x05, 0x60) + build_frame(0x05, 0x69)[:4]
        frames = parse_stream(stream, tick_tx=True)
        self.assertEqual(len(frames), 1)


class TestVerdicts(unittest.TestCase):
    def levels(self, frames):
        _stats, verdicts = assess(frames)
        return {v["check"]: v["level"] for v in verdicts}

    def test_scbkd_attempt_is_not_acceptance(self):
        frames = parse_stream(
            build_frame(0x05, 0x76, CP_RANDOM, scb_type=0x11, scb_data0=0),
            tick_tx=True)
        self.assertEqual(self.levels(frames)["scbkd_install_mode"], "WARN")

    def test_plaintext_keyset_fails(self):
        frames = parse_stream(build_frame(0x05, 0x75, b"\x01\x10" + bytes(16)),
                              tick_tx=True)
        self.assertEqual(self.levels(frames)["plaintext_sensitive_commands"], "FAIL")

    def test_plaintext_raw_warns(self):
        frames = parse_stream(build_frame(0x85, 0x50, b"\x00\x20\x01"),
                              tick_tx=False)
        self.assertEqual(self.levels(frames)["plaintext_credential_replies"], "WARN")

    def test_broadcast_warns(self):
        frames = parse_stream(build_frame(0x7F, 0x61), tick_tx=True)
        self.assertEqual(self.levels(frames)["broadcast_traffic"], "WARN")

    def test_clean_sc_passes(self):
        wire, _led = sc_session_frames()
        frames = [parse_stream(w, tick_tx=(i % 2 == 0))[0] for i, w in enumerate(wire)]
        sess = Session(SCBK)
        for frame in frames:
            sess.process(frame)
        lv = self.levels(frames)
        self.assertEqual(lv.get("secure_channel_used"), "PASS")
        self.assertNotIn("scbkd_install_mode", lv)


class TestSecureChannelDecrypt(unittest.TestCase):
    def test_handshake_and_encrypted_led(self):
        wire, led_data = sc_session_frames()
        frames = [parse_stream(w, tick_tx=(i % 2 == 0))[0] for i, w in enumerate(wire)]
        self.assertEqual(len(frames), 6)
        sess = Session(SCBK)
        for f in frames:
            sess.process(f)
        led = frames[4]
        self.assertEqual(led.code, 0x69)
        self.assertTrue(led.mac_ok)
        self.assertEqual(led.decrypted, led_data)
        ack = frames[5]
        self.assertTrue(ack.mac_ok)

    def test_mac_tamper_detected(self):
        wire, _led = sc_session_frames()
        bad = bytearray(wire[4])
        bad[12] ^= 0x01  # flip a bit inside the encrypted block
        c = crc16(bad[1:-2])
        bad[-2:] = bytes([c & 255, c >> 8])
        frames = parse_stream(bytes(bad), tick_tx=True)
        sess = Session(SCBK)
        # replay handshake so session keys exist, then the tampered frame
        for i, w in enumerate(wire[:4]):
            sess.process(parse_stream(w, tick_tx=(i % 2 == 0))[0])
        sess.process(frames[0])
        self.assertFalse(frames[0].mac_ok)


class TestDefensiveEvidence(unittest.TestCase):
    def test_poll_and_interrupted_handshake_inconclusive(self):
        for wire in (build_frame(5, 0x60),
                     build_frame(5, 0x76, CP_RANDOM, scb_type=0x11, scb_data0=1)):
            self.assertEqual(dict((v["check"], v["level"]) for v in
                                  assess(parse_stream(wire, True))[1])["secure_channel_used"],
                             "INCONCLUSIVE")

    def test_invalid_and_wrong_direction_do_not_count(self):
        bad = bytearray(build_frame(5, 0x75, bytes(18)))
        bad[-1] ^= 1
        wrong = build_frame(0x85, 0x76, CP_RANDOM, scb_type=0x11, scb_data0=0)
        stats, verdicts = assess(parse_stream(bytes(bad) + wrong, True))
        self.assertEqual(stats["scbkd_attempts"], 0)
        self.assertFalse(stats["plaintext_sensitive"])
        self.assertEqual(stats["bad_check"], 1)
        self.assertEqual(stats["malformed"], 1)

    def test_correlated_ack_nak_and_mismatch(self):
        cmd = parse_stream(build_frame(5, 0x68, bytes(4)), True)[0]
        for address, seq, tx, code, expected in (
                (0x85, 1, False, 0x40, "FAIL"),
                (0x85, 1, False, 0x41, "INFO"),
                (0x86, 1, False, 0x40, None),
                (0x85, 2, False, 0x40, None),
                (0x85, 1, True, 0x40, None)):
            reply = parse_stream(build_frame(address, code, seq=seq), tx)[0]
            levels = {v["check"]: v["level"] for v in assess([cmd, reply])[1]}
            self.assertEqual(levels.get("pd_plaintext_command_response"), expected)

    def test_metadata_and_pcap_export(self):
        from osdp_dissect import write_pcap
        marker = b"synthetic-PIN-badge-key"
        raw = build_frame(5, 0x75, marker)
        f = parse_stream(raw, True)[0]
        f.decrypted = marker
        # Human-readable output stays metadata-only...
        self.assertNotIn(marker.hex(), f.describe())
        # ...while pcap export is verbatim (research-tool policy).
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "out.pcap")
            write_pcap([f], path)
            with open(path, "rb") as fh:
                blob = fh.read()
        magic, vmaj, vmin, zone, sig, snaplen, linktype = struct.unpack_from(
            "<IHHiIII", blob, 0)
        self.assertEqual(magic, 0xA1B2C3D4)
        self.assertEqual((vmaj, vmin), (2, 4))
        # DLT_USER15: LibOSDP's OSDP_PCAP_LINK_TYPE (private-use range)
        self.assertEqual(linktype, 162)
        sec, usec, incl, orig = struct.unpack_from("<IIII", blob, 24)
        self.assertEqual((sec, usec, incl, orig), (0, 0, len(f.raw), len(f.raw)))
        self.assertEqual(blob[40:40 + len(f.raw)], f.raw)

    def test_new_handshake_resets_session_and_direction(self):
        wire, _ = sc_session_frames()
        frames = [parse_stream(w, i % 2 == 0)[0] for i, w in enumerate(wire)]
        sess = Session(SCBK)
        for frame in frames[:4]:
            sess.process(frame)
        sess.process(parse_stream(wire[0], True)[0])
        sess.process(frames[4])
        self.assertIsNone(frames[4].mac_ok)
        self.assertEqual(next(v["level"] for v in assess(frames)[1]
                              if v["check"] == "secure_channel_used"), "INCONCLUSIVE")

    def test_cli_metadata_output_and_verbatim_pcap(self):
        marker = b"synthetic-PIN-badge-key"
        raw = build_frame(5, 0x75, marker)
        with tempfile.TemporaryDirectory() as directory:
            capture = os.path.join(directory, "capture.txt")
            pcap = os.path.join(directory, "out.pcap")
            with open(capture, "w") as fh:
                fh.write("1 TX " + raw.hex() + "\n")
            tool = os.path.join(os.path.dirname(__file__), "..", "tools", "osdp_dissect.py")
            for args in ([], ["--json"], ["--write-pcap", pcap]):
                result = subprocess.run([sys.executable, tool, capture] + args,
                                        capture_output=True, text=True)
                # stdout/stderr never carry the payload, even with --write-pcap
                self.assertNotIn(marker.hex(), result.stdout + result.stderr)
                self.assertNotIn(marker.decode(), result.stdout + result.stderr)
            self.assertTrue(os.path.exists(pcap))
            # parse_stream drops the leading mark byte; the pcap carries the
            # frame from its SOM, exactly like the dissector's Frame.raw
            expected = parse_stream(raw, True)[0].raw
            with open(pcap, "rb") as fh:
                self.assertIn(expected, fh.read())

    def test_rejected_default_attempt_and_bad_crc_do_not_pass(self):
        attempt = parse_stream(build_frame(5, 0x76, CP_RANDOM, scb_type=0x11,
                                           scb_data0=0), True)[0]
        nak = parse_stream(build_frame(0x85, 0x41, b"\x06"), False)[0]
        levels = {v["check"]: v["level"] for v in assess([attempt, nak])[1]}
        self.assertEqual(levels["scbkd_install_mode"], "WARN")
        self.assertEqual(levels["secure_channel_used"], "INCONCLUSIVE")
        wire, _ = sc_session_frames()
        frames = [parse_stream(w, i % 2 == 0)[0] for i, w in enumerate(wire)]
        frames[4].check_ok = False
        sess = Session(SCBK)
        for frame in frames:
            sess.process(frame)
        self.assertIsNone(frames[5].mac_ok)


if __name__ == "__main__":
    unittest.main()
