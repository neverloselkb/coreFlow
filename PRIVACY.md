# Privacy Policy (개인정보처리방침)

**This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.**

---

## Summary

CoreFlow is a local-first, open-source hardware and network monitoring application.

- **No Telemetry or Tracking**: CoreFlow does not collect, store, or transmit analytics, crash telemetry, hardware fingerprints, usage statistics, or personal data to any developer or third-party server.
- **Local-Only Dashboard**: The built-in web UI server binds strictly to `127.0.0.1` (loopback) with per-session random authentication tokens (`HttpOnly; SameSite=Strict`). All user preferences, game play logs, and CSV exports are stored locally on the user's machine.

## User-Initiated Network Connections

CoreFlow only performs outbound network requests in the following explicit, transparent scenarios:

1. **Update Check & Download (User-Initiated)**: When the user clicks *Check for Updates* or *Update*, CoreFlow queries the official GitHub Releases API (`https://api.github.com/repos/neverloselkb/coreFlow/releases`) and downloads release artifacts from `https://github.com/neverloselkb/coreFlow/releases/` with fail-closed SHA-256 verification.
2. **Latency Measurement (Ping)**: Standard ICMP echo probes to public DNS (`1.1.1.1` / `8.8.8.8`) or the remote server of an actively running game to display real-time ping and jitter. No personal or application payload data is sent.
3. **External Reputation Lookup (User-Clicked)**: In the Network Security Monitor, clicking *VT IP* or *VT File* opens the public VirusTotal website in the user's default browser only when explicitly triggered by the user.

## Contact

For privacy or security questions, please open a GitHub Security Advisory or issue at [https://github.com/neverloselkb/coreFlow](https://github.com/neverloselkb/coreFlow).
