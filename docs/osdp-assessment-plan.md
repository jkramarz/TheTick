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
2. Key material (SCBK/MK/session keys) is **never** logged, never served
   over HTTP/BLE, never exported in captures. Logs may carry a short key
   fingerprint only.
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
- [ ] Fix `osdp_loop()` refresh timing bug (`elapsed - now`, never updated)
- [ ] PD command handler: per-command logging; `KEYSET`/`COMSET` persisted
      to `config.txt` (and RAM mirrors) before ACK-equivalent return;
      `LED/BUZZER/TEXT/OUT/STATUS/MFG` logged with parameters
- [ ] CP event handler: card reads into existing log/BLE pipeline
      (`HEX:bits`), keypress/MFG/status logged; enable notifications
      (online / SC active / SCBK-D used)
- [ ] `security=` config modes for both roles (incl. PD plaintext via
      `osdp_pd_set_capabilities()` COMM_SECURITY=0 after setup)
- [ ] Configurable PD identity (vendor/model/serial/firmware) for fidelity
- [ ] Bounds-check `osdp_transmit_id()`; add keypad (PIN) event injection
- [ ] HTTP auth: `/txid` authenticated; `/config.txt`+`/log.txt` not served
      unauthenticated; keys masked in editor-served config views
- [ ] `esp_random()`-backed `osdp_fill_random()` (spike: symbol ownership
      vs TinyAES in PlatformIO build) — or document as known limitation
- [ ] Implement or remove dead `mk` config (CP KEYSET type-0 path)

### Phase 1 — CP assessor MVP (verify a PD)
- [ ] `/osdp/status` JSON (mode, security, online, SC, SCBK-D, PD ID, caps,
      counters); `/osdp/cmd` manual submissions (LED/BUZZER/TEXT/OUT/STATUS/
      MFG/COMSET/KEYSET, confirm-gated destructives)
- [ ] `/osdp/run` non-blocking assessment job: discover → ID/caps →
      SC posture → harmless probes (LED blink, BUZZER blip, STATUS,
      OUT-NOP) → verdicts; results appended to `/osdp-results.txt` + log
- [ ] Web page `osdp.html.j2` + `page-osdp.js` (status/caps tables, command
      forms, run-assessment, verdicts) + nav/root routing; JS unit tests

### Phase 1b — SCBK-D probe & takeover test (verify a PD, destructive)
- [ ] Detect install-mode acceptance *without* reprovisioning if a fork
      patch (`no_auto_keyset`) proves clean; otherwise document the
      3.0.8 auto-KEYSET behaviour as the probe and gate accordingly
- [ ] Takeover job: KEYSET to operator-chosen key → verify SC on new key →
      restore original key when known; loud finding when not restorable

### Phase 2 — verify a CP (fake-PD observations) + scanner/sniffer
- [ ] Continuous PD-side observation counters/verdicts from the tap:
      CP attempts SC / uses SCBK-D / sends KEYSET / falls back to plaintext /
      plaintext sensitive commands / broadcast commands
- [ ] `/osdp/report` synthesises CP verdicts; counter reset endpoint
- [ ] Address/baud discovery scan (batched contexts; heap measured)
- [ ] Passive listen-only sniffer mode + baud hunt; capture download

### Phase 3 — host tooling
- [ ] `tools/osdp_dissect.py`: frame decode (header/SCB/cmd/CRC-16-ITU
      seed 0x1D0F / checksum), statistics, §3-style verdicts, pcap export
      (linktype 162), optional offline SC decrypt with operator SCBK
- [ ] `test/test_osdp_dissect.py` vectors; C++ tap-parser host test if a
      compiler is available; JS tests (Phase 1)

### Phase 4 — later / separate epics
- [ ] Raw tamper & fuzz layer (seq/checksum/length/replay) — needs raw TX path
- [ ] FILE_TX abuse checks; LibOSDP v4 migration spike; dual-transceiver
      inline-MITM hardware option

### Docs
- [ ] README OSDP section updated (modes, assessment usage, safety)
- [ ] This file's progress log current at handover

## Progress log

- 2026-12-17 — Research doc `docs/osdp-security-assessment.md` written.
  Plan file created; implementation starting with Phase 0 + host dissector
  (defines tap logic with tests), then firmware (tap, handlers, security
  modes, CP assessor, PD-side CP observation), HTTP endpoints + UI, builds.

## Handover notes / open issues

- No hardware bench available in the dev environment used so far: two-Tick
  loopback and vendor-device tests remain **to be done on the bench**
  (procedure in research doc §7). Host-side tests + `pio run` builds are the
  available evidence until then.
- LibOSDP 3.0.8 has no per-command completion callbacks; CP job outcomes are
  inferred from notifications + tap-observed replies.
- Pinned-build RNG (`rand()`) caveat stands until the Phase-0 spike lands.
