# Lumma Stealer — 2026-01-31

## Overview
- Source: https://www.malware-traffic-analysis.net/2026/01/31/index.html
- Duration: ~624 s (~10 min)
- Victim: 10.1.21[.]58 — Host name: DESKTOP-ES9F3ML — User: gwyatt
- DC: 10.1.21[.]2 (WIN-LU4L24X3UB7) — AD domain: win11office[.]com
- LAN: 10.1.21[.]0/24
- Original alert: ET MALWARE Lumma Stealer Victim Fingerprinting Activity (153.92.1[.]49:80)

## Infection chain
| Time (s) | Stage | Evidence |
|---|---|---|
| ~46 | Suspicious site before C2, likely lure page (unconfirmed) | 104.21.48.156 (Cloudflare), SNI media.megafilehub4.lat, victim sent 166 kB / received 50 kB (not a download); reached by the user's browser (Chrome JA4 t13d1516h2_8daaf6152771_d8a2da3f94cd) |
| 92.5 → 122.0 | C2 + exfiltration burst | 153.92.1[.]49, SNI whitepepper[.]su, 16 TLS connections in 30 s + HTTP on port 80 |
| 90.5 | Likely C2 attempt | 62.72.32.156, SNI whooptm.cyou, ~ 12 kB total, symmetric; same TLS client fingerprint (t13d201200_2b729b4bf6f3_e24568c0d440) as the whitepepper.su C2, 2 s before it || 90.5 | Likely C2 attempt | 62.72.32.156, SNI whooptm.cyou, ~12 kB total, symmetric; same TLS client fingerprint (t13d201200_2b729b4bf6f3_e24568c0d440) as the whitepepper.su C2, 2 s before it |
| 123.0 | Follow-on download | 80.97.160[.]24, SNI holiday-forever[.]cc, 119 kB received |
| 126.6, 127.8 | Follow-on download | 104.21.9[.]36 (Cloudflare), SNI communicationfirewall-security[.]cc, 136 kB received |

## C2
- Server: 153.92.1[.]49 — TLS on 443 (SNI whitepepper[.]su) + HTTP on 80
- HTTP check-in URI: /api/set_agent?id=&token=&agent=
- User-Agent: Chrome/144 string, reused across "Chrome" and "Edge" check-ins (to verify against TLS fingerprint in Phase 4)
- Timing: burst — gaps 0.1–7 s over ~30 s, then stops. No periodic beacon.
- TLS client: 14/16 whitepepper[.]su connections use t13d201200_2b729b4bf6f3_e24568c0d440 (Windows TLS library, no ALPN) while HTTP claims Chrome/144 → UA/TLS mismatch. Same JA4 seen on benign traffic in lumma (2) and netsupport → not unique.

## IOCs
| Type | Value | Role |
|---|---|---|
| Domain | media.megafilehub4.lat | pre-C2 site visited in browser, likely lure (unconfirmed) |
| Domain | whooptm.cyou | likely C2 attempt (same TLS fingerprint as main C2) |
| Domain | whitepepper[.]su | main C2 / exfil |
| Domain | holiday-forever[.]cc | follow-on download |
| Domain | communicationfirewall-security[.]cc | follow-on download |
| IP | 104.21.48[.]156 | megafilehub (Cloudflare) |
| IP | 62.72.32[.]156 | whooptm |
| IP | 153.92.1[.]49 | main C2 |
| IP | 80.97.160[.]24 | holiday-forever |
| IP | 104.21.9[.]36 | communicationfirewall-security (Cloudflare) |
| URI | /api/set_agent | C2 check-in |

## Detection ideas (→ Phase 5)
- SNI / DNS whitepepper.su (.su TLD rarely legitimate)
- HTTP URI starts with /api/set_agent (already covered by the ET rule that raised the original alert)
- TLS side: SNI is where our rules can add value (not covered by the original alert). JA3/JA4 alone are NOT usable: every malicious JA4 is shared with benign traffic (Windows TLS library also used by Office, Adobe, other Windows software)
- Burst: >10 TLS connections to the same new domain within 30 s
- Chrome UA over HTTP but Windows-library JA4 over TLS to the same server (verified in Phase 4). Links two flows, so it can't be a single Suricata rule → analysis-level detection (future work)
## MITRE ATT&CK candidates
- T1071.001 Web Protocols: HTTP/HTTPS C2
- T1573 Encrypted Channel: TLS C2
- T1041 Exfiltration Over C2 Channel: burst to whitepepper[.]su
- T1105 Ingress Tool Transfer: follow-on downloads after exfil

## Cross-check with MTA answers
- Confirmed: victim 10.1.21[.]58, C2 whitepepper[.]su / 153.92.1[.]49, follow-on .cc domains (described as "follow-up malware")
- Not covered by the answers (own observations): media.megafilehub4.lat (likely lure, browser-visited), whooptm.cyou (likely C2 attempt, TLS fingerprint evidence)
- Note: answers PDF contains typos (10.1.28.58, 154.92.1.49); values above verified against the pcap

## Comparison note
- Lumma: short burst, no beacon
- NetSupport: one long connection, fixed 60 s beacon, no jitter
- WarmCookie: one new connection per check-in, ~6 s beacon, jittered
