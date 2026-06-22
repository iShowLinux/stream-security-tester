# Stream Security Tester

A Python security research tool for testing common vulnerabilities in streaming platforms (HLS, DASH, custom streaming APIs, etc.).

**Created for educational and authorized penetration testing only.**

## Features

- **IDOR Testing**: Tests for Insecure Direct Object References on stream IDs and management endpoints
- **Authentication Bypass Testing**: Checks if endpoints can be accessed without proper credentials
- **SSRF Testing**: Basic Server-Side Request Forgery checks in URL parameters (common in streaming/CDN pipelines)
- Modular and easily extensible

## Common Vulnerabilities This Tool Helps Research

- Authentication flaws in streaming API/backend
- Insecure Direct Object References (IDOR)
- Weak access control on stream management interfaces
- Vulnerabilities in CDN or video delivery pipelines
- Server-Side Request Forgery (SSRF) or Remote Code Execution (RCE) in streaming control panels

## Usage

```bash
# Basic scan
python3 stream_vuln_tester.py https://streaming.example.com

# With authentication token
python3 stream_vuln_tester.py https://streaming.example.com --token YOUR_BEARER_TOKEN_HERE
```

### Example Output
```
=== Streaming Platform Security Tester ===
Target: https://streaming.example.com

[+] Testing for Authentication flaws...
[+] Testing for IDOR on stream objects...
[+] Testing for SSRF in streaming/CDN pipeline...

=== SUMMARY ===
AUTH   : VULNERABLE? (2 findings)
IDOR   : VULNERABLE? (3 findings)
SSRF   : No obvious issues (0 findings)
```

## Legal & Ethics

**WARNING**: Only use this tool against systems you have **explicit written permission** to test.

Unauthorized scanning of production streaming services (including FIFA, sports broadcasters, or commercial CDNs) is illegal.

This tool was created in response to research around streaming platform vulnerabilities, such as the reported FIFA World Cup stream remote takeover bug.

## Disclaimer

This is a basic research tool. It is **not** a replacement for professional security testing tools like Burp Suite, Nuclei, or ffuf.

Always follow responsible disclosure practices.

## Contributing

Feel free to add more test modules (HLS playlist analysis, token manipulation, WebSocket testing, etc.).

---

**Repository**: https://github.com/iShowLinux/stream-security-tester
**Author**: Created with Hermes Agent
