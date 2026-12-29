# CyberShield Endpoint Agent — Phase 6 local lab client

Python 3.12+ standard library only. Run interactively, in the foreground on an explicitly
authorized local lab asset. Linux tested. Metadata is limited to self-reported OS family
and fixed client version; sends only monotonic heartbeat sequence thereafter. No file or
process inspection, host address discovery, machine commands, service installation,
independent hardware attestation, or real security event collection. The optional
`--synthetic-events` flag submits two fixed, invented tests after the first heartbeat.
No real security logs, event messages or arbitrary payloads are collected.

1. In the web console, register a lab asset and record a current `endpoint_telemetry`
   authorization; confirm local consent in Endpoint agents and issue a token.
2. Start the local development backend at 127.0.0.1:8000; from the project root run:

   ```bash
   python agent/agent.py --once
   ```

   Type YES and paste the short-lived token into the hidden prompt. The token is exchanged
   once for a scoped credential. The one-shot mode sends one heartbeat and exits.
   Omit --once to run foreground heartbeats every 30 seconds until Ctrl+C.
   To test event ingestion, use a fresh enrollment and `python agent/agent.py --once --synthetic-events`.
   Then open Security events and confirm the two recorded tests. The default agent
   remains heartbeat-only.

3. Refresh Endpoint agents. Online means an accepted heartbeat in the last 120 seconds,
   not a healthy or protected device. Revoke the credential after use, including after
   a lost response/error. Reissue to restart; no secrets or state are persisted.
   Do not paste tokens into command arguments, logs, chats or public locations.

The client only accepts literal HTTP loopback addresses, does not use proxies or follow
redirects, and does not retry ambiguous failures. Transport, identity and deployment for
remote devices are future hardening work. No production use. Machine protocol is disabled
when the API is configured in production mode.
