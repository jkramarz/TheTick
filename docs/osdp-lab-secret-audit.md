# OSDP lab secret audit

**Warning: lab use only.** Enabling this feature stores usable key material,
card credentials and keypad data in plaintext on the device. Anyone with
access to the device or a downloaded audit file can use those credentials.
Protect physical access and the management interface; disable the feature
and clear the evidence when the lab exercise ends.

In the web configuration editor, set `[osdp]` `audit_secrets=true`, save,
and reboot. It defaults to `false` (including when absent). Changing the
setting takes effect after reboot. With the runtime setting disabled, the
audit file is removed on configuration load. Filesystem removal is not
secure flash erasure: wear levelling, backups and previously downloaded
copies may retain data.

Evidence is stored separately at `/osdp-secret-audit.jsonl`, not in the
ordinary log, serial, BLE or display. It stops accepting records at 65536
bytes rather than overwriting old evidence; full storage, write errors or
power loss can also lose records. Export and clear it regularly. Each line
has milliseconds since boot (not wall-clock time; wraps and resets), event,
direction relative to the Tick, OSDP address, reader, format, length, outcome
and hex-encoded bytes. For cards, length is bits for raw formats and bytes
for ASCII; keypress length is bytes. For KEYSET, format is the key type.
Keypress records can contain individual keystrokes, not necessarily a
complete PIN.

Received events are observations, not proof of access being granted.
Transmitted events and KEYSETs marked `submitted` were queued locally, not
necessarily sent or accepted. A received KEYSET marked
`persisted_ack_pending` was stored locally before the library sends its ACK;
it does not assert that the peer received the ACK. This records application
callbacks and explicit key submissions only, not arbitrary bus frames,
library-internal provisioning keys or session keys.

HTTP integration must authenticate both download and clear, avoid exposing
the path through a generic static file handler, disable response caching and
stream the file rather than loading it into memory. `osdp_secret_audit_path()`
returns the SPIFFS path and `osdp_clear_secret_audit()` removes it (true also
when absent). Do not broadcast file contents to any other sink.

The authenticated management API provides:

* `GET /osdp/audit` downloads the JSONL file as an attachment. It returns
  `404` when no audit file exists and sends `Cache-Control: no-store`.
* `POST /osdp/audit/clear` clears the file. It reports whether the file was
  cleared or was already absent; a filesystem clear failure returns `500`.
  This response also sends `Cache-Control: no-store`.

For example, using the management credentials configured under `[http]`:

```sh
curl --user "$TICK_USER:$TICK_PASSWORD" \
  http://192.168.4.1/osdp/audit --output osdp-secret-audit.jsonl
curl --user "$TICK_USER:$TICK_PASSWORD" \
  --request POST http://192.168.4.1/osdp/audit/clear
```

These are plaintext HTTP lab endpoints. Treat the downloaded file as highly
sensitive, use only on an isolated trusted network, and delete local copies
when the exercise ends.
