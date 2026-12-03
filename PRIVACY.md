# Privacy & Compliance Statement (PIPL & GDPR)

WordYeah Captcha is built for privacy-by-design and domestic/international compliance:
- **Zero Cookies**: No tracking cookies or localStorage identifiers are set by the widget.
- **Zero Cross-Site Fingerprinting**: No canvas, WebGL, audio, or font fingerprinting.
- **Zero Third-Party Outbound Transfer**: Designed for same-origin reverse proxy (`/_challenge/*`),
  keeping all traffic strictly on the host site's own domain and servers.
- **Ephemeral Salted IP Hashing**: Client IP addresses are processed only as per-process
  salted one-way SHA-256 hashes in memory for rolling 60-second rate-limit and difficulty
  escalation windows, and are never persisted in plaintext.
