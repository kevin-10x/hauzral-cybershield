# Network fixture demonstration

From the root directory, run `python network_lab/fixture.py` in an interactive
terminal against the local Phase 8 API. An owner/admin must first register a
test/development asset, record documented current passive network monitoring
authorization, and issue a network-source credential from Network security.
Consent explicitly and paste the credential at the hidden prompt. The credential
is scoped and displayed once in the browser, usable until expiry or invalidation.
The client uses only a literal HTTP loopback API; it disables proxies and
redirects. It submits three fixed invented records and a duplicate retry (same
IDs). It never captures traffic, discovers hosts, reads files or runs commands.
No secrets are persisted or accepted as CLI flags. Revoke when complete.

## Offline import and retry queue

Use invented JSON lines only. Export Suricata EVE records with event_type flow, dns, tls or alert and proto, or Zeek JSON records with _path conn, dns or ssl and proto. Add the Zeek stream identifier when the exporter omits it. Unsupported records reject the entire import. A Suricata alert maps to a synthetic policy failure, never a real threat assertion. Each line counts as one sample. Only generated IDs, type, transport, operator-declared direction and count enter the queue. Addresses, queries, signatures, file contents and names are discarded. This is an offline format adapter with no sensor capture.

From the project root, after issuing the scoped synthetic credential in Network security, run

    python network_lab/import_logs.py --confirm-synthetic --queue /tmp/lab.sqlite --source eve --input network_lab/example.eve --direction internal
    python network_lab/import_logs.py --confirm-synthetic --queue /tmp/lab.sqlite --source zeek --input network_lab/example.zeek --direction internal
    python network_lab/import_logs.py --confirm-synthetic --queue /tmp/lab.sqlite --deliver

Use the same credential for each invocation. The queue binds pending entries to its SHA-256 fingerprint. Use a new private path for each exercise and one writer at a time. Limits are 1 MiB per input, 16 KiB per line, 1,000 queued entries and 10 per delivery. Replay the delivery command after an interrupted response. Reimporting the original file generates new IDs. Revoked credentials cannot deliver pending records. Dispose of the private queue under the lab retention policy.
