# OSDP security-assessment tooling — plan & progress log

_handover document; keep this file up to date as work proceeds. Companion
research: `docs/osdp-security-assessment.md`._

## Goal

Make The Tick able to **verify that the PD and the CP connected to it are
safe against common OSDP attacks**, in both directions:

- **Tick as rogue CP → target PD** ("is this reader/peripheral safe?"):
  discovery/fingerprinting, secure-channel posture (plaintext downgrade,
  SCBK-D/install-mode acceptance, wrong-key handling), unauthenticated
  actuation (`LED/BUZZER/TEXT/OUT`), address/baud redirection (`COMSET`),
  key reprovisioning (`KEYSET`), broadcast abuse, manufacturer-command surface.
- **Tick as fake PD behind a reader → target CP** ("is this panel safe?"):
  does the CP attempt a secure channel, does it fall back to plaintext when
  SC fails or is refused, does it use SCBK-D / push a `KEYSET` to a PD in
  install mode, does it send sensitive commands in plaintext or to the
  broadcast address, does it accept forged credentials/PINs (existing
  injection path).

"Safe" verdicts must be evidence-based (observed wire behaviour), not
inferred from library state alone.

## Safety rules (non-negotiable)

1. Destructive checks (`KEYSET` takeover, `COMSET` redirect, raw fuzzing)
   are opt-in per run, confirm-gated in the UI, and must restore original
   state where it is known (and say loudly when restore is impossible).
2. Key material (SCBK/MK/session keys) is never logged, never served
   over HTTP/BLE. Logs may carry a short key fingerprint only. **Revised
   2026-12-23 (maintainer decision):** verbatim frame capture is a
   research-tool feature -- if key material or credentials are on the wire,
   they appear in capture dumps and pcap exports; capture files must
   therefore be handled as sensitive (capture endpoints stay auth-gated).
   The opt-in secret audit file remains behind `audit_secrets=`.
3. Authorised-testing use only (consistent with project positioning).
4. Nothing in assessment mode may broadcast-fuzz or spray `COMSET`/`KEYSET`
   by default.

## Architecture decisions

- Stay on pinned LibOSDP 3.0.8 for this work (fixes + app-layer tooling);
  v4 upgrade is a separate epic with a build spike (see research doc §4.3).
- Insert a **raw frame tap** at Tick's existing channel callbacks
  (`osdp_serial_send/recv_func`) — one choke point sees everything both roles
  send/receive. Shared parser logic lives in `include/tick_osdp_tap.h`
  (pure C++, host-testable); `tools/osdp_dissect.py` mirrors it offline and
  adds pcap export + optional offline SC decryption (keys stay on host).
- Verdicts are computed twice from the same evidence: on-device
  (`/osdp/status`, `/osdp/report`, results logged to SPIFFS) for field use,
  and in the host dissector for captured traffic.
- Explicit `[osdp] security=` modes replace implicit empty-key behaviour:
  `plaintext | scbk | install | enforce`.
- Assessment jobs are non-blocking state machines driven from `osdp_loop()`
  (≤50 ms refresh cadence), never blocking the loop.

## Work plan

### Phase 0 — correctness & safety prerequisites
- [x] Fix `osdp_loop()` refresh timing bug (`elapsed - now`, never updated)
- [x] PD command handler: per-command logging; `KEYSET`/`COMSET` persisted
      to `config.txt` (and RAM mirrors) before ACK-equivalent return;
      `LED/BUZZER/TEXT/OUT/STATUS/MFG` logged with parameters
- [x] CP event handler: card reads into existing log/BLE pipeline
      (`HEX:bits`), keypress/MFG/status logged; enable notifications
      (online / SC active / SCBK-D used) — pipeline routing landed 2026-12-23
- [x] `security=` config modes for both roles (incl. PD plaintext via
      `osdp_pd_set_capabilities()` COMM_SECURITY=0 after setup)
- [x] Configurable PD identity (vendor/model/serial/firmware) for fidelity
- [x] Bounds-check `osdp_transmit_id()`; add keypad (PIN) event injection
- [ ] HTTP auth: `/txid` authenticated; `/config.txt`+`/log.txt` not served
      unauthenticated; keys masked in editor-served config views
      — **deliberately deferred 2026-12-23**: this hardening was in the same
      WIP as the OSDP work but is not OSDP-specific; track as its own change
- [ ] `esp_random()`-backed `osdp_fill_random()` (spike: symbol ownership
      vs TinyAES in PlatformIO build) — or document as known limitation
- [ ] Implement or remove dead `mk` config (CP KEYSET type-0 path) — still
      dead: `/osdp/cmd` keytype=0 submits operator-provided bytes; the
      `mk=` config value is parsed but not consumed. Decide: wire a
      master-key derivation path or drop the option.

### Phase 1 — CP assessor MVP (verify a PD)
- [x] `/osdp/status` JSON (mode, security, online, SC, SCBK-D, PD ID, caps,
      counters); `/osdp/cmd` manual submissions (LED/BUZZER/TEXT/OUT/STATUS/
      MFG/COMSET/KEYSET, confirm-gated destructives)
- [x] `/osdp/run` non-blocking assessment job: wait-online → STATUS → LED
      blink → BUZZER blip → OUTPUT-NOP → verdicts; results appended to
      `/osdp-results.txt` + log. ID/caps are read out via `/osdp/status`
      (auto-discovery on online) rather than as separate job steps.
- [x] Web page `osdp.html.j2` + `page-osdp.js` (status/caps tables, command
      forms, run-assessment, verdicts) + nav/root routing; JS unit tests

### Phase 1b — SCBK-D probe & takeover test (verify a PD, destructive)
- [ ] Detect install-mode acceptance *without* reprovisioning if a fork
      patch (`no_auto_keyset`) proves clean; otherwise document the
      3.0.8 auto-KEYSET behaviour as the probe and gate accordingly — the
      assessment job currently surfaces `keyset_sent_by_cp_lib` from the
      tap as the (destructive-by-design) probe signal
- [ ] Takeover job: KEYSET to operator-chosen key → verify SC on new key →
      restore original key when known; loud finding when not restorable

### Phase 2 — verify a CP (fake-PD observations) + scanner/sniffer
- [x] Continuous PD-side observation counters/verdicts from the tap:
      CP attempts SC / uses SCBK-D / sends KEYSET / falls back to plaintext /
      plaintext sensitive commands / broadcast commands
- [x] `/osdp/report` synthesises CP verdicts; counter reset endpoint
- [x] Address/baud discovery scan — landed 2026-12-23 as `/osdp/scan`:
      read-only POLL/ID/CAP sweep, one probe context at a time (heap-
      bounded, no batching needed), configurable bauds/addr range, stop
      endpoint, findings JSONL + progress JSON + UI bus-map table
- [x] Frame capture download — landed 2026-12-23: verbatim rolling ring
      (4–128 KiB), text lines for the dissector + standard pcap (linktype
      162 / DLT_USER15, LibOSDP-compatible), control endpoints + UI, per the
      revised capture policy in the safety rules above
- [ ] Passive listen-only sniffer role + baud hunt (Tick as a pure tap; the
      rig's second USB-RS485 adapter covers this meanwhile)

### Phase 3 — host tooling
- [x] `tools/osdp_dissect.py`: frame decode (header/SCB/cmd/CRC-16-ITU
      seed 0x1D0F / checksum), statistics, §3-style verdicts, pcap export
      (linktype 162), optional offline SC decrypt with operator SCBK
- [x] `test/test_osdp_dissect.py` vectors; C++ tap-parser host test
      (`test/test_osdp_tap.cpp`); JS tests (Phase 1)

### Phase 4 — later / separate epics
- [ ] Raw tamper & fuzz layer (seq/checksum/length/replay) — needs raw TX path
- [ ] FILE_TX abuse checks; LibOSDP v4 migration spike; dual-transceiver
      inline-MITM hardware option

### Docs
- [x] README OSDP section updated (modes, assessment usage, safety)
- [x] This file's progress log current at handover

## Progress log

- 2026-12-17 — Research doc `docs/osdp-security-assessment.md` written.
  Plan file created; implementation starting with Phase 0 + host dissector
  (defines tap logic with tests), then firmware (tap, handlers, security
  modes, CP assessor, PD-side CP observation), HTTP endpoints + UI, builds.
- 2026-12-23 (capture) — `osdp_capture_dump()` implemented: verbatim frame
  ring (rolling, 4–128 KiB, oldest dropped), text export in the dissector's
  input format + standard pcap (linktype 162 / DLT_USER15, LibOSDP-compatible;
  Wireshark opens it but has no native OSDP dissector — field decoding stays
  with `tools/osdp_dissect.py`), `GET/POST /osdp/capture` + UI card, and the
  host-side `--write-pcap` re-enabled. Maintainer revised safety rule 2:
  research-tool captures carry whatever is on the wire, secrets included.
- 2026-12-23 — `osdp` branch rebased onto `master` (HTTPS web interface +
  port-80 redirector + NimBLE 2.6.1 fix) and the OSDP WIP squashed into
  `fa92f16`: tap parser + host dissector, PD fidelity (KEYSET/COMSET
  persistence, per-command logging, opt-in secret audit), `security=` modes,
  configurable PD identity, CP commands/events/notifications, assessment
  job, HTTP surface + UI, JS/Python/C++ tests. Non-OSDP hardening from the
  same WIP (auth rework, config editor, upload/serveStatic restrictions) was
  deliberately left out — see the Phase 0 note; the stale JS test for the
  dropped upload-disabling behaviour was removed with it. This session:
  Phase 2 bus discovery scan (`/osdp/scan`, read-only POLL/ID/CAP sweep with
  stop + bus-map UI) and Phase 0 remainder — CP card reads now flow through
  `card_read_handler()` (log/BLE/LCD, `HEX:bits`). `pio run -e osdp` green;
  bench validation still pending.

## Handover notes / open issues

- No hardware bench available in the dev environment used so far: two-Tick
  loopback and vendor-device tests remain **to be done on the bench**
  (procedure in research doc §7). Host-side tests + `pio run` builds are the
  available evidence until then.
- LibOSDP 3.0.8 has no per-command completion callbacks; CP job outcomes are
  inferred from notifications + tap-observed replies.
- Pinned-build RNG (`rand()`) caveat stands until the Phase-0 spike lands.
- The discovery scan pauses the configured PD context while it runs (both
  contexts share the UART channel); a live secure-channel session with the
  configured PD is re-negotiated after the scan. Bench-verify the scan on a
  multi-PD bus with mixed baud rates (research doc §7 rig); worst-case full
  sweep (5 bauds × 126 addresses) takes several minutes by design.
