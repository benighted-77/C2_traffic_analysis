# WarmCookie — 2024-08-15

## Overview
- Source: https://www.malware-traffic-analysis.net/2024/08/15/index.html
- Duration: 1,962 s (~33 min), 18,189 packets
- Victim: 10.8.15[.]133
- DC: 10.8.15[.]4 (WIN-JEGJIX7Q9RS) — AD domain: lafontainebleu[.]org
- LAN: 10.8.15[.]0/24

## Infection chain
| Time (s) | Stage | Evidence |
|---|---|---|
| ~74 | Lure page (fake FedEx) | HTTP to 104.21.55[.]70 (Cloudflare), Host quote.checkfedexexp[.]com, browser UA (Edge 127) |
172.67.170.159 (Cloudflare), SNI business.checkfedexexp.com, ~1.5 MB; non-browser client (JA4 t13d201100_2b729b4bf6f3_9e7b989ebec8, no ALPN, shared with 19 benign Windows connections)
| 135.9 | Payload download via BITS | HEAD + GET /data/0f60a3e7baecf2748b1c8183ed37d1e4 to 72.5.43[.]29:80, UA "Microsoft BITS/7.8", ~166 kB |
| 196.9 | First C2 check-in | GET / to 72.5.43[.]29:80 |
| 197–199 | Upload to C2 | 3× POST /, ~317 kB sent by victim |
| 204 → end | Beaconing | GET / every ~6 s |

## C2
- Server: 72.5.43[.]29:80 — plain HTTP, raw IP (Host header = IP, no domain)
- Pattern: new short TCP connection per check-in (~0.4 s, ~ 9–11 frames, ~ 1.2 kB), ~ 305 connections (306 requests)
- Methods: GET / (beacon), POST / (upload)
- User-Agent: "Mozilla / 5.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1; .NET CLR 1.0.3705)"
  - malformed: spaces around "/" (real browsers send "Mozilla/5.0")
  - claims IE6 on Windows XP from a modern host
- Beacon timing: gaps 5.9, 3.5, 6.9, 5.7, 7.3, 6.4, 5.6, 6.0 s → mean ≈ 6 s, jittered (not constant)

## IOCs
| Type | Value | Role |
|---|---|---|
| Domain | quote.checkfedexexp[.]com | lure page |
| Domain | business.checkfedexexp[.]com | lure download |
| IP | 104.21.55[.]70 | lure (Cloudflare) |
| IP | 172.67.170[.]159 | lure (Cloudflare) |
| IP | 72.5.43[.]29 | payload host + C2 |
| URI | /data/0f60a3e7baecf2748b1c8183ed37d1e4 | payload download path |
| User-Agent | Mozilla / 5.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1; .NET CLR 1.0.3705) | C2 client |
| User-Agent | Microsoft BITS/7.8 (to a raw IP) | payload download |

## Detection ideas (→ Phase 5)
- UA contains "Mozilla / 5.0" (malformed): strong, low FP
- BITS UA to a raw IP with /data/<32 hex> path
- HTTP to a raw IP on port 80, repeated at high frequency
- Lure domain *.checkfedexexp[.]com: precise but easy for the attacker to change

## MITRE ATT&CK candidates
- T1197 BITS Jobs: BITS UA on payload download
- T1105 Ingress Tool Transfer: /data/... download
- T1071.001 Web Protocols: HTTP C2
- T1041 Exfiltration Over C2 Channel: POST uploads
- T1036 Masquerading (to verify): fake browser UA

## Benign periodic baseline
- SMB to DC (10.8.15[.]4:445) at 902.7 s and 1802.7 s → every 900 s, same as NetSupport: Windows domain behaviour, not C2

## Comparison note
- NetSupport: one long connection, fixed 60 s beacon, no jitter
- WarmCookie: one new connection per check-in, ~6 s beacon, jittered
- Lumma: short burst, no beacon
