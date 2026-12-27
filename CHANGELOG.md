# Changes

## 1.0.0

First release.

- Milter for Postfix and Sendmail, on a TCP port or a Unix socket
- Sender checks: SPF, DKIM, DMARC, ARC, reverse DNS, HELO name
- Content checks: links, headers and attachments, including files in ZIP, gzip
  and tar archives
- A decision model through Ollama, LM Studio, vLLM or SGLang
- Marks, delays (greylisting) or rejects mail by score, or only logs with
  `dry_run`
- 11 DNS blocklists, all off by default
- `aimilter check`, `scan` and `calibrate`
- RPM and DEB packages for x86_64 and arm64
