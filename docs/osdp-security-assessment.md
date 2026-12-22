# OSDP security-assessment tooling: research and roadmap

Status: research only — no firmware changes proposed in this document are
implemented yet. Verified against the tree at `master` (`3fb14ec`, plus the
maintainer's uncommitted `platformio.ini`/`.vscode` edits, untouched) and the
pinned LibOSDP copy in `.pio/libdeps/ble/libosdp` (v3.0.8, fork
`goToMain/libosdp#88a7788`). External claims about upstream LibOSDP v4 were
checked against <https://doc.osdp.dev> on 2026-12-17; upstream moved to the
`osdp-dev` org and v4 is a breaking API rewrite (see §4.3).

## 1. TL;DR recommendation

The Tick is *almost* an OSDP assessment tool already: it has the right radio
(ESP32-C3), the right transceiver (half-duplex RS-485, THVD1410/2410), a
LibOSDP-based PD that can inject credentials, and a CP mode that compiles in
both PlatformIO envs. What is missing is everything that makes the difference
between "a bit of OSDP" (README comparison table) and an assessment instrument:

1. **CP mode discards everything it learns.** Events, PD identity, capabilities
   and secure-channel state are thrown away by stub callbacks
   (`src/tick_osdp.cpp:121-133`). There is no way to ask a target PD who it is,
   nor to learn whether a secure channel came up, in plaintext, or on the
   well-known default key.
2. **Security posture is implicit and surprising.** An empty `scbk=` in
   `data/config.default` does *not* mean "no secure channel" for the PD: the
   pinned LibOSDP silently puts a keyless PD into install mode
   (`osdp_pd.c:1158-1167` in the pinned copy), i.e. it will accept a handshake
   on the public SCBK-D and a `KEYSET` from anyone on the bus. Conversely a
   keyless CP never attempts SC at all and runs plaintext.
3. **State-changing commands are ACKed and forgotten.** The PD command handler
   returns 0 for every command, so LibOSDP ACKs `KEYSET`/`COMSET` and switches
   keys/address/baud in RAM, but Tick never persists them — a reboot silently
   reverts provisioning. As a fake-PD test harness this makes Tick unfaithful
   to the device it impersonates.
4. **Secure-channel randomness on this build is `rand()`.** The PlatformIO
   LibOSDP build excludes the OpenSSL/mbedTLS backends and links TinyAES,
   whose `osdp_fill_random()` is libc `rand()` scaled
   (`src/crypto/tinyaes.c:49-57` in the pinned copy). CP and PD nonces — and
   therefore session keys derived from them — are not cryptographically
   strong on ESP32-C3 as shipped. Upstream v4 uses `esp_random()` on
   ESP32/Arduino; on v3.0.8 this needs a deliberate fix (§5, Phase 0).

Recommended order (§6): **Phase 0** correctness/safety fixes →
**Phase 1** a read-only CP assessor (discovery + posture checks) →
**Phase 1b** opt-in SCBK-D takeover test with restore → **Phase 2** multi-drop
scanner + passive sniffer with host-side dissector → **Phase 3** raw-frame
tamper/fuzz layer → **Phase 4** PD-emulator fidelity and (optional) LibOSDP
v4 upgrade / dual-transceiver inline hardware. Do not start with a v4 upgrade
or new hardware: both are the long poles, and Phases 0–2 are valuable on
v3.0.8 today.

## 2. Current state (verified)

### 2.1 PD mode (`tick_mode_osdp_pd`) — works, narrowly

- `pd_info` is hardcoded: vendor `31337`, model `153`, serial `0x01020304`,
  firmware `0x0A0B0C0D`, address/baud from `[osdp]` config
  (`src/tick_osdp.cpp:49-81`, `data/config.default:53-62`). LibOSDP adds
  default capabilities (CRC support, communication security = AES-128,
  receive buffer size, OSDP version 2.2) on top of Tick's LED/readers/
  card-format caps (pinned `osdp_pd.c:59-81`).
- Credential injection works via HTTP/BLE → `transmit_id()` →
  `osdp_transmit_id()` (`src/TheTick.cpp:317-320`,
  `src/tick_osdp.cpp:105-119`): raw Wiegand format only, reader 0,
  direction hardcoded to 1. There is **no bounds check** tying `bitcount`
  to the 64-byte `cardread.data` array or to the hex string length — an
  over-long `/txid?v=…` value overflows/truncates silently. There is no
  keypad-event (PIN) injection API at all.
- `osdp_pd_event_handler()` logs "Received an OSDP command!" and returns 0
  for *every* command (`src/tick_osdp.cpp:121-126`). Consequences:
  - `KEYSET` (new SCBK): LibOSDP ACKs and adopts the key in RAM
    (pinned `osdp_pd.c:1041-1045`), Tick never writes it to `config.txt`.
    The next boot is back to the configured key — or to install mode if
    `scbk=` is empty. **Provisioning a Tick-PD appears to succeed and is lost.**
  - `COMSET` (new address/baud): LibOSDP switches address/baud in RAM after
    the callback; Tick never persists `[osdp] address/baudrate` and never
    reconfigures its UART, so the emulated PD silently leaves the bus at the
    old settings the CP no longer speaks.
  - `LED`/`BUZZER`/`TEXT`/`OUTPUT`/`STATUS`/`MFG`/`FILE_TX`: ACKed, never
    acted on and never reported. A CP under test gets a believable ACK for a
    display/buzzer/relay action that did not happen — a fidelity trap when
    Tick is used to judge panel behaviour.
- `osdp_mk` is parsed from config (`src/tick_config_handling.cpp:46,155-156`)
  and declared (`include/tick_default_config.h:97`) but **never used**:
  `osdp_mk_raw` is declared and left zero (`src/tick_osdp.cpp:48`). Master-key
  → SCBK derivation is a real OSDP mechanism (pinned `osdp_compute_scbk()`,
  used by the CP when a `KEYSET` command carries key type 0), but Tick exposes
  no path to it: the config key is dead and misleading.

### 2.2 CP mode (`tick_mode_osdp_cp`) — compiled, struck-through, inert

README strikes CP mode out (lines 90, and §104-108 describes PD only), yet
both envs build with `-D USE_OSDP_CP=1` (`platformio.ini:40,56`) and the mode
is selectable in config. Its behaviour:

- `osdp_init()` builds a one-PD context at the single configured address/baud
  and clears the PD caps/ID (`src/tick_osdp.cpp:192-210`). No address scan,
  no baud scan, no multi-drop.
- `osdp_loop()` submits a `nullptr` command every cycle — i.e. plain polling
  (`src/tick_osdp.cpp:223-226`).
- `osdp_cp_event_handler()` discards **all** events (`src/tick_osdp.cpp:128-133`):
  card reads never reach `append_log()`/`card_read_handler()`/BLE/syslog/LCD,
  keypresses, manufacturer replies and status reports vanish.
- Notifications are not enabled (`flags = 0`, no
  `OSDP_FLAG_ENABLE_NOTIFICATION`), so even LibOSDP's own SC/online signals
  (`notify_sc_status()`, pinned `osdp_cp.c:966-981`, which *does* distinguish
  "SC active with SCBK-D") are dropped before reaching Tick.
- `transmit_id()` has no CP case (`src/TheTick.cpp:305-324`): in CP mode every
  HTTP/BLE "send" is a logged no-op. There is no API to submit
  `OSDP_CMD_LED/BUZZER/TEXT/OUTPUT/KEYSET/COMSET/MFG/STATUS` — the exact
  commands an assessment needs — although the pinned C++ wrapper exposes
  `submit_command()`, `get_pd_id()`, `get_capability()`, `get_sc_status_mask()`
  (pinned `include/osdp.hpp:38-46,100-118`).
- Logger is `OSDP_LOG_DEBUG` to nowhere persistent (`logger_init(…, NULL)`),
  so even LibOSDP's own diagnostic conclusions ("SC active with SCBK-D. Set
  SCBK", pinned `osdp_cp.c:1107`) only appear on the USB serial console.

### 2.3 Cross-cutting defects that matter for assessment tooling

- **Refresh-loop bug:** `osdp_loop()` compares `elapsed - now > 50` with
  `elapsed` never updated (`src/tick_osdp.cpp:217-228`). Unsigned underflow
  makes the condition permanently true, so `refresh()` runs every loop
  iteration. It "works" by accident and burns CPU; any assessment state
  machine built on this loop inherits the bug.
- **Weak SC randomness (see §1.4):** pinned TinyAES `osdp_fill_random()`
  uses `rand()`/`RAND_MAX`. Session keys are derived from SCBK + first 6 bytes
  of CP-random (pinned `osdp_sc.c:28-59`), so predictable CP-random ⇒
  predictable session keys for a given SCBK. On ESP32-C3 the fix source is
  `esp_random()` (hardware TRNG), not available to the pinned build as-is.
- **Keys at rest and over HTTP:** `scbk`/`mk` live in plaintext SPIFFS
  `config.txt`. `/txid` has **no** authentication check at all
  (`src/tick_http.cpp:37-50`), and `/config.txt` + `/log.txt` are registered
  via `serveStatic()` (`src/tick_http.cpp:347-348`) which bypasses the
  `basicAuthFailed()` wrapper used by other handlers. When an operator sets
  HTTP credentials and an SCBK, anyone on the LAN can read the key and inject
  credentials. For a tool whose whole job is handling other people's keys,
  this must be fixed before the feature surface grows (Phase 0).
- **OSDP "DoS" is a placebo:** `jamming_enable()` in OSDP modes calls
  `osdp_drain()`, which pulls the *Wiegand* D0/D1 pins low
  (`src/TheTick.cpp:116-121`, `src/tick_osdp.cpp:83-91`). It does not touch
  the RS-485 pair, so it cannot jam an OSDP bus; the web UI "DoS MODE" label
  overpromises in OSDP mode.
- **No OSDP web page:** `src_data/` has Wiegand/Clock&Data/dashboard/editor
  templates; there is no `osdp.html.j2`/`page-osdp.js`, no nav entry, and `/`
  in OSDP modes falls through to the dashboard (`src/tick_http.cpp:78-92`).
- **No OSDP tests:** `test/` contains a Node harness for the Clock&Data page
  JS and an (uninitialised here) `stimuli` submodule. The LibOSDP Python/C
  test suites shipped in the pinned tree are unused. Firmware binary is
  ~1.46 MB against a 3 MB `huge_app` slot, so flash headroom is not the
  constraint; RAM and testability are.

## 3. What an OSDP security assessment must answer

Ordered roughly by destructiveness. "Lib 3.0.8" = capability of the pinned
library as integrated today vs. as exposed by its API.

| # | Check | Question answered | Method | Destructive? | Lib 3.0.8 today |
|---|-------|-------------------|--------|--------------|-----------------|
| 1 | Discovery & fingerprint | Which PDs (address, baud), vendor/model/serial/firmware, OSDP version, capability bitmap (readers, LED/buzzer/text, outputs, CRC vs checksum, buffer sizes, smartcard/bio)? | CP `CMD_ID` + `CMD_CAP` per address/baud; decode `REPLY_PDID`/`REPLY_PDCAP` | No | Possible (`get_pd_id`/`get_capability`) but discarded; single address only |
| 2 | Plaintext acceptance | Does the PD/CP pair operate with **no** secure channel? Does the CP *allow* downgrade when SC fails (LibOSDP goes ONLINE plaintext after retry, pinned `osdp_cp.c:1151-1157`)? | CP with no SCBK / `ENFORCE_SECURE` off; compare online vs SC-status masks | No | Possible, invisible without notifications |
| 3 | SCBK-D / install-mode acceptance | Does the PD accept a handshake on the public default key `3031…3F` (ASCII `0123456789:;<=>?`, pinned `osdp_sc.c:12-15`) and then a `KEYSET`? I.e. is it left in install mode? | CP with a configured key: CHLNG fails on real key → library retries SCBK-D → **auto-KEYSETs the configured key** (pinned `osdp_cp.c:1106-1114,800-808`) | **Yes, if it proceeds to KEYSET** | Works silently — see caveat below |
| 4 | Wrong-key & plaintext-command rejection | Does the PD NAK plaintext `KEYSET`/`COMSET`/`OUT` (expect `NAK SC_COND`/`SC_UNSUP`)? Does it reject a bad cryptogram/MAC? | Rogue CP: plaintext sensitive cmds; SC with wrong SCBK | No (may drop PD offline briefly) | CP side available; needs raw or ENFORCE variants to force conditions |
| 5 | Rogue-CP actuation | From an unauthenticated bus position, can the attacker drive LED/buzzer/text, flip outputs, or redirect the PD (`COMSET` → new address/baud = persistent DoS/hijack)? | CP submits `LED/BUZZER/TEXT/OUT/COMSET`, observe PD + bus | COMSET: yes; others: no | Commands exist in API; Tick exposes none |
| 6 | Broadcast abuse | Does the PD answer `ID`/`CAP` at `0x7F`, and obey broadcast `COMSET`/`KEYSET`? | CP with `OSDP_CMD_FLAG_BROADCAST` (blocked under `ENFORCE_SECURE`) | COMSET broadcast: yes | API supports flag |
| 7 | Integrity downgrade | Does the PD accept 8-bit checksum when it advertises CRC-16, wrong sequence numbers, or replayed frames/credentials? | Raw frame tampering: flip check char, replay seq, resend captured `REPLY_RAW` | No–maybe | **Not via LibOSDP API** — needs raw layer (Phase 3) |
| 8 | Credential & PIN injection (PD-side) | Does the panel accept forged raw card data / keypad PINs from a replacement PD, in plaintext and under SC? ACK-only vs acted-on fidelity as in §2.1 | Tick-as-PD submits `CARDREAD`/`KEYPRESS` via HTTP/BLE/UI | No | Card-only, raw-Wiegand only, unbounded length |
| 9 | Manufacturer surface | What does `CMD_MFG` (0x80) accept per vendor OUI? Undocumented config/firmware commands are the classic hiding place | CP `MFG` probes; PD-mode canned replies | Potentially | API exists (`osdp_cmd_mfg`); unused |
| 10 | File transfer | Does `CMD_FILETRANSFER` allow unauthenticated firmware/config push, and is integrity checked? | CP `FILE_TX` with crafted file (LibOSDP file ops) | **Yes** | File engine exists in lib; Tick registers no ops |
| 11 | Smartcard / biometrics | Transparent-reader (`XWR`/`XRD`), PIV/GENAUTH, BIOREAD — present in OSDP ≥2.2, absent in 3.0.8 API surface Tick uses | — | — | Only via v4 upgrade; out of MVP scope |

**Caveat on check 3 (important design constraint).** On pinned LibOSDP there
is no "probe-only" mode: the CP state machine *automatically* follows a
successful SCBK-D handshake with `KEYSET` of its configured SCBK
(pinned `osdp_cp.c:1103-1114`). If Tick's CP has no SCBK configured, SC is
disabled entirely and the probe never happens (pinned `osdp_cp.c:1474-1484`,
`osdp_common.h:536-540`). So today the choices are "no probe" or "probe that
also reprovisions the target to the configured key". A non-destructive
detect-then-decide probe needs either a small patch to the pinned fork
(already a fork — Tick pins `goToMain/libosdp` with its own merge commits) or
the v4 API. This is Phase 1b (§6). Note v4 also *changes* this area
semantically: CP refuses SCBK-D fallback on an address that previously ran
SC, and SCBK-D/all-zero keys are refused as real keys — test scripts written
against 3.0.8 semantics must be re-validated after any upgrade.

## 4. Foundations and constraints

### 4.1 Pinned LibOSDP 3.0.8 (what we have)

- CP/PD both work over a byte channel — Tick's
  `osdp_serial_send/recv_func` (`src/tick_osdp.cpp:93-103`) is the single
  choke point where a raw tap (Phase 2/3) can be inserted without touching
  the library.
- Application commands available: `OUTPUT, LED, BUZZER, TEXT, KEYSET,
  COMSET, MFG, FILE_TX, STATUS` (pinned `osdp.h:708-720`); events:
  `CARDREAD, KEYPRESS, MFGREP, STATUS, NOTIFICATION` (`osdp.h:894-900`).
  Wire-level `POLL/ID/CAP/CHLNG/SCRYPT/KEEPACTIVE…` are library-internal.
- Notifications exist but are opt-in (`OSDP_FLAG_ENABLE_NOTIFICATION`) and
  carry `arg0/arg1` (SC status: active?, SCBK-D? — pinned `osdp.h:851-895`).
  `osdp_cp_modify_flag()` (C API only) can toggle `ENFORCE_SECURE` at runtime
  (pinned `osdp_cp.c:1669-1685`); the C++ wrapper Tick uses does not expose it.
- Packet/data trace (`OSDP_FLAG_CAPTURE_PACKETS`) requires a
  `CONFIG_OSDP_PACKET_TRACE` build; the PlatformIO `library.json` explicitly
  excludes `osdp_diag.c` and both crypto backends except TinyAES. Capturing
  via `osdp_diag` would need build surgery; capturing at Tick's channel
  callbacks needs none.
- No per-command completion callback in 3.0.8: `submit_command()` returns a
  queueing status, outcomes must be inferred from notifications, reply
  timeouts (200 ms, max 8 retries per pinned config) and raw-tap correlation.
  This is the single biggest API friction for a scripted assessor.

### 4.2 Hardware reality

- One half-duplex RS-485 transceiver, UART1 in `UART_MODE_RS485_HALF_DUPLEX`
  with software RTS, receiver permanently enabled for collision detection,
  terminator GPIO-controllable (`src/tick_osdp.cpp:144-176`). This supports:
  CP probing, PD emulation, and **passive listen-only tapping** (DE held off,
  RE on) if firmware implements a raw receive path bypassing LibOSDP.
- It does **not** support true inline man-in-the-middle (decrypt on one side,
  re-encrypt on the other) — that needs two transceivers/UARTs. ESP32-C3's
  UART0 is the debug console; a future board spin (the project already forks
  hardware revisions) could add a second transceiver for MITM/replay work.
  List this as Phase 4 hardware option, not a software promise.
- Baudrates: config validates 9600/19200/38400/115200/230400
  (`src/tick_config_handling.cpp:143-148`). Real buses often boot PDs at
  9600 and `COMSET` them up; a scanner must try low baud first and survive a
  PD changing rate mid-scan.

### 4.3 Upstream v4 (what changed since the pin)

Fetched from doc.osdp.dev (v4.0.0 changelog, 2026-11-29):
one-channel-per-context APIs, **application-owned commands/events with
completion callbacks** (`OK/FAILED/FLUSHED/ABORTED`) — exactly what a
scripted assessor wants; typed notifications; `osdp_metrics()`; ESP32/Arduino
first-class with `esp_random()`; SC hardening (no SCBK-D fallback after a
real session on an address, refusal of SCBK-D/all-zero as configured keys,
keyless PD no longer accepts SCBK-D unless `INSTALL_MODE` is explicitly set);
full OSDP 2.2 command set incl. smartcard/biometrics/TRS.
Cost: "almost every application needs source changes" — `tick_osdp.cpp` would
be substantially rewritten, and PlatformIO availability/version behaviour of
the new packaging must be spiked before committing. Treat v4 as a separate
epic with a go/no-go spike (build a loopback CP↔PD under `pio`, measure flash/
RAM), not as a drop-in bump. A v3.2.x intermediate bump is also possible but
buys little for tooling beyond bug fixes; the fork-patch route (§3 caveat)
keeps momentum on 3.0.8.

Host-side ecosystem worth reusing rather than reinventing: LibOSDP's Python
bindings and `osdpctl` (upstream), and its `.pcap` packet-trace format
(linktype 162 in pinned config). Commercial analysers (e.g. Osprio) exist;
Tick's differentiator is field placement behind the reader plus WiFi/BLE
control, not replacing a bench analyser. Any host dissector Tick ships
should interop with those captures rather than invent a format (§5).

## 5. Proposed architecture

### 5.1 Firmware changes (sketch)

- **`src/tick_osdp.cpp` refactor** into: channel+tap (`osdp_serial_*` gain
  optional raw-frame ring-buffer logging), PD role, CP role, and a small
  **assessment job state machine** (`osdp_assess_*`) driven from `osdp_loop()`
  at the documented ≤50 ms refresh cadence (fix §2.3 bug first). Jobs never
  block the loop; each step is a submit + wait-for-notification/timeout.
- **Event plumbing:** CP events formatted into the existing log grammar
  (`boot; millis; facility; text`) via `card_read_handler()` for card reads
  (`HEX:bitcount`, compatible with Wiegand page tooling), dedicated facilities
  `osdp-cp`, `osdp-keypad`, `osdp-mfg`, `osdp-notif` otherwise. Enable
  `OSDP_FLAG_ENABLE_NOTIFICATION` for CP; surface online/SC/SCBK-D via
  `append_log()` and the HTTP status endpoint.
- **PD fidelity:** command callback switches on `cmd->id`: KEYSET → persist
  hex key to config (rewrite `[osdp] scbk`) *before* returning 0, return
  error if the write fails; COMSET/COMSET_DONE → persist address/baudrate and
  reconfigure UART after the reply; LED/BUZZER/TEXT/OUT/STATUS/MFG → log
  parameters, ACK only behaviours Tick can truthfully ACK (document the rest
  in UI as "ACKed, not acted"). **Never log key bytes** — log a short
  fingerprint (e.g. first 4 hex of SHA-256) if correlation is needed.
  Configurable PD identity/caps replace the hardcoded `pd_info` block.
- **Explicit security modes** replacing the implicit empty-key behaviour,
  e.g. `[osdp] security = plaintext | scbk | install | enforce` mapping to
  (`scbk` ptr, `OSDP_FLAG_INSTALL_MODE`, `OSDP_FLAG_ENFORCE_SECURE`), with a
  loud serial/LCD/HTTP warning in `install` mode. `mk` either implemented
  (CP-side KEYSET type 0) or removed from config/docs — no dead options.
- **RNG fix:** provide `osdp_fill_random()` backed by `esp_random()` and
  exclude/replace TinyAES's version (fork patch or backend switch to the
  ESP32-built-in mbedTLS — spike both; symbol ownership in the PlatformIO
  build decides). Until fixed, label SC results from Tick itself as
  "session-key randomness unaudited" — an assessor must not silently
  demonstrate weak crypto *by being* weak crypto.
- **HTTP/BLE API additions** (auth-gated, destructive ones POST + confirm):
  `GET /osdp/status` (mode, online?, SC?, SCBK-D?, PD id/caps, baud/addr),
  `GET /osdp/pds` (discovered table), `POST /osdp/cmd` (LED/BUZZER/TEXT/OUT/
  STATUS/MFG/COMSET/KEYSET with JSON params), `POST /osdp/scan` (start
  address/baud sweep), `GET /osdp/results` (JSONL findings). Fix `/txid`
  auth and `serveStatic` auth bypass in the same pass; mask `scbk`/`mk` in
  any config-serving path.
- **UI:** `src_data/osdp.html.j2` + `data/static/page-osdp.js` following the
  Wiegand page pattern, header nav entry under "Interface", `/` routing for
  OSDP modes, capability/ID tables rendered from `/osdp/pds`, destructive
  actions visually separated with confirmation. Reuse the existing
  Node-test pattern (`test/*.test.cjs`) for pure JS helpers (capability
  decoding, command-param validation).

### 5.2 Host-side tooling (`tools/`, new)

- **Dissector/decryptor** (Python, `cryptography` AES): parse the raw tap
  format (recommend: SLIP/COBS-framed or hex+timestamp JSONL over
  `/osdp/results` download, *and/or* emit LibOSDP-compatible `.pcap`), decode
  header/SCB/CRC-vs-checksum, and when the operator supplies the SCBK offline,
  derive session keys per spec (SCBK + CP-random from CHLNG) to decrypt
  SCS_17/18 blocks and verify MAC chains. Keys stay on the host; firmware
  never exports session keys.
- **Report generator:** findings JSONL → human-readable assessment summary
  (per-PD table of §3 checks with pass/fail/na + evidence frame refs).
- **Bench scripts:** two-Tick null-modem harness (CP-Tick ↔ PD-Tick) running
  the §3 matrix unattended; later, recorded-frame replay against a native
  LibOSDP build for regression.

### 5.3 Topology modes to document explicitly

1. **Rogue CP** (Tick replaces panel on the bench/bus): checks 1–6, 9, 10.
2. **Fake PD** (Tick behind the reader, current placement): check 8 plus
   PD-fidelity behaviour (§2.1) — how the *panel* responds to a rogue reader.
3. **Passive tap** (Tick spliced on A/B, DE off, real CP+PD untouched):
   capture for offline dissection; no injection. Electrically safe,
   firmware-new (raw UART path, baud hunting).
4. **Inline MITM:** *not* on current hardware (§4.2); future dual-transceiver
   option only.

## 6. Roadmap

Effort is T-shirt relative to a maintainer fluent in this codebase; hardware
bench time dominates.

### Phase 0 — correctness & safety (prerequisite for everything)

- Fix `osdp_loop()` timing; enable CP notifications; route CP events into
  logging/LCD/BLE/syslog; PD callback: KEYSET/COMSET persistence + per-command
  logging; explicit `security=` modes + install-mode warning; bounds-check
  `osdp_transmit_id()`; implement or delete `mk`; HTTP auth fixes + key
  masking; correct the OSDP DoS label (or implement real RS-485 jamming and
  rename it honestly).
- Spike: `esp_random()`-backed `osdp_fill_random()` on the pinned build.
- Accept: two-Tick bench shows KEYSET/COMSET surviving reboot on the PD side;
  CP card reads appear in `log.txt` as `HEX:bits`; `/config.txt` requires auth.

### Phase 1 — CP assessor MVP (single PD)

- `/osdp/status` + ID/caps readout (`get_pd_id`/`get_capability` +
  notification tracking), manual command submission endpoint + minimal UI
  page, `ENFORCE_SECURE` toggle via re-setup or `osdp_cp_modify_flag()` (C API).
- Checks 1, 2, 4 (plaintext/wrong-key rejection observations), 5 (LED/BUZZER/
  TEXT/OUT), 9 (MFG probe with configurable payload).
- Accept: against a bench PD (Tick or vendor reader), operator can produce a
  per-PD posture summary without serial console; results persist in log.

### Phase 1b — SCBK-D test with controlled destructiveness

- Fork patch (or v4, if the spike lands first): "probe SCBK-D, stop before
  KEYSET" option; then explicit opt-in **takeover** job: KEYSET to a chosen
  investigator key → verify SC on new key → **restore original key** if known,
  else print a loud "target reprovision required" finding. Pre-flight banner
  + typed confirmation in UI; results logged with key fingerprints only.
- Accept: install-mode bench PD is detected without key change in probe
  mode; takeover+restore round-trip demonstrated on the bench rig and
  documented as the operator procedure.

### Phase 2 — discovery scanner + passive sniffer

- Scanner: iterate addresses 0–126 (skip/handled-special 127 broadcast) ×
  bauds, batched into CP contexts sized to measured heap (do not assume 127
  PD contexts fit; recreate contexts per batch), recording ID/cap/status per
  responder. Handle PDs that `COMSET` away mid-scan.
- Sniffer mode: raw listen-only UART capture → host dissector (§5.2) with
  optional offline SC decryption. Baud auto-hunt by trial decode.
- Accept: scanner maps a multi-PD bench bus (≥3 PDs, mixed baud/SC settings)
  unattended; sniffer capture decrypts correctly given the SCBK, shows
  ciphertext-only without it.

### Phase 3 — raw-frame tamper & fuzz layer

- Bypass LibOSDP at the channel callback: craft/replay frames with chosen
  seq, checksum-vs-CRC, length, mark byte; replay captured plaintext
  credential replies; malformed-length fuzzing against PD (CP mode) and
  malformed replies against panels (PD mode). Rate-limited, target-address
  locked, hard abort in UI; never broadcast-fuzz by default.
- Accept: deterministic tamper cases (bad CRC accepted?, seq replay accepted?,
  plaintext replay accepted?) each produce a logged finding; fuzz runs are
  resumable and bounded.

### Phase 4 — fidelity, upgrade decision, hardware options

- PD emulator profiles (configurable vendor/model/serial/fw/caps incl.
  `COMMUNICATION_SECURITY` level, CRC off, small buffers) for panel-side
  testing; FILE_TX abuse checks (check 10) once file ops exist.
- LibOSDP v4 migration epic *or* continued fork maintenance — decide from the
  Phase-0/1b spikes; v4 completion callbacks would simplify Phases 1–3
  state machines and unlock checks 11 (smartcard/bio) later.
- Optional hardware: dual-transceiver inline MITM board; isolated tap front-end.
- Accept: migration decision recorded with build-size/RAM measurements;
  emulator profile reproduces a chosen vendor PD's ID/cap surface.

## 7. Test strategy

- **Bench rig (primary):** two Ticks back-to-back over RS-485 (null-modem
  wiring), one scripted as CP, one as PD, sweeping the matrix
  {plaintext, SCBK, install/SCBK-D, enforce} × {right key, wrong key, none}
  × {KEYSET, COMSET, LED, MFG, OUTPUT}. Automate pass/fail from
  `/osdp/results` + PD-side logs — this also covers the existing credential
  injection path end-to-end.
- **Host-native:** stub-channel unit tests feeding recorded frames into a
  native LibOSDP+Tick-logging build (the pinned tree's Python examples show
  the pattern); JS helper tests in the existing `test/*.test.cjs` style.
- **Regression:** `pio run -e ble` and `-e ota` must both build (different
  partitions/flags); watch RAM (heap during scans) and flash (currently
  ~1.46 MB of 3 MB). Keep `USE_OSDP` builds able to exclude CP or PD role
  via flags so small configurations stay possible.
- **Field safety:** every destructive check (§3: 3-takeover, 5-COMSET, 6, 10,
  Phase-3 fuzz) requires explicit operator opt-in per run, logs pre/post
  state (address/baud/key fingerprint, never key material), and — where the
  original state is known — restores it and verifies.

## 8. Risks and open questions

- **Vendor quirks** will dominate field value: incomplete CRC support,
  `KEYSET` ACKs in plaintext after session discard (pinned lib already
  special-cases this, `osdp_phy.c:628-643`), PDs that never leave install
  mode, CPs that happily downgrade. The findings model must record *observed
  wire behaviour*, not just lib-inferred state — another argument for the
  raw tap early.
- **Fork maintenance:** Tick pins a fork-of-fork line (`goToMain`) whose
  contributor line includes the Tick maintainer; upstream now lives at
  `osdp-dev/libosdp`. Any fork patch (probe mode, RNG) needs an upstreaming
  plan or an explicit decision to carry it.
- **RAM for scanning:** per-PD context cost on ESP32-C3 must be measured
  before promising a 127-address sweep in one context (§6 Phase 2 batches).
- **Legal/safety scope:** this tooling operates on access-control buses and
  can lock out legitimate users (COMSET/KEYSET) or actuate outputs. The
  README/docs should state authorised-testing-only use, and destructive
  actions should be gated as in §5.1 — consistent with the project's existing
  red-team positioning (Black Hat Asia 2025 usage) rather than a new stance.
- **Unverified externally:** whether a maintained Wireshark/sigrok OSDP
  dissector exists today was not confirmed during this pass (web search was
  unavailable); §5.2 assumes Tick ships its own until that check is done.

## Appendix A — key pinned-library behaviours relied on above

All in `.pio/libdeps/ble/libosdp` (v3.0.8 unless noted):

- SCBK-D bytes `30 31 … 3F`; session keys from SCBK + CP-random —
  `src/osdp_sc.c:12-59`.
- CP auto-retry with SCBK-D then auto-KEYSET to configured key —
  `src/osdp_cp.c:800-808, 1101-1114`; SC disabled when no SCBK configured —
  `src/osdp_cp.c:1474-1484`, `src/osdp_common.h:536-540`.
- KEYSET requires active SC and adopts key in RAM on ACK —
  `src/osdp_pd.c:593-630, 1041-1045`; COMSET adopts addr/baud in RAM —
  `src/osdp_pd.c:507-528, 1046-1068`.
- Keyless PD ⇒ install mode flag set automatically —
  `src/osdp_pd.c:1158-1167` (behaviour changed in upstream v4: explicit
  `OSDP_FLAG_INSTALL_MODE` required).
- TinyAES random = libc `rand()` — `src/crypto/tinyaes.c:49-57`.
- PlatformIO build excludes diag/mbedTLS/OpenSSL — `library.json` `srcFilter`.

## Appendix B — Tick file references

- PD/CP setup, handlers, loop: `src/tick_osdp.cpp`
- Mode dispatch, jamming, transmit routing: `src/TheTick.cpp:104-144,263-349`
- Config incl. dead `mk`: `src/tick_config_handling.cpp:46,127-160`,
  defaults `data/config.default:53-62`
- HTTP surface & auth gaps: `src/tick_http.cpp:37-50,169-185,205-354`
- Build flags/pin: `platformio.ini:22,28-57`
- UI templating pattern to follow: `src_data/wiegand.html.j2`,
  `data/static/page-wiegand.js`, hook in `platformio_utils.py:15-34`
