# NetSupport RAT — 2026-02-28

## Overview
- Source: https://www.malware-traffic-analysis.net/2026/02/28/index.html
- Duration: 15,689 s (~4h20), 15,512 packets
- Victim: 10.2.28[.]88
- DC: 10.2.28[.]2 (Kerberos/LDAP/SMB/RPC)
- LAN: 10.2.28[.]0/24

## Infection chain
| Time (s) | Stage | Evidence |
|---|---|---|
| 44.9 | C2 session opened | TCP to 45.131.214[.]85:443 (stream 40), stays open until the end of the capture |
| 45.0 | First check-in | POST /fakeurl.htm, CMD=POLL |
| 45.2 | Server replies with encrypted command | CMD=ENCD + DATA= |
| 105.9 → end | Heartbeat | victim sends 232 bytes every ~60 s (~260 heartbeats) |

Note: delivery stage not visible in this capture (infection happened before it starts).

## C2
- Server: 45.131.214[.]85:443 — plain HTTP on port 443 (not TLS)
- Pattern: one keep-alive TCP connection for the whole capture (15,637 s)
- Request: POST http://45.131.214[.]85/fakeurl.htm
- User-Agent: NetSupport Manager/1.3
- Server header: NetSupport Gateway/1.92
- C2 domain: vadusa[.]xyz — DNS queries frames 1559, 1747; answer frame 2566 (44.889 s) → 45.131.214[.]85; C2 connection opens 2 ms later (stream 40). HTTP Host header then uses the raw IP.
- Protocol: CMD=POLL check-in, then CMD=ENCD with encrypted DATA
- Beacon timing: gaps ~60.1 s, constant 232-byte payload → almost no jitter
- No TLS on the C2 (plain HTTP on 443) → JA3/JA4 not applicable

## IOCs
| Type | Value | Role |
|---|---|---|
| IP | 45.131.214[.]85 | C2 |
| Port | 443 (plain HTTP) | C2 port, mimics HTTPS |
| URI | /fakeurl.htm | C2 endpoint |
| User-Agent | NetSupport Manager/1.3 | C2 client |
| Server header | NetSupport Gateway/1.92 | C2 server |
| Domain | vadusa[.]xyz | C2 domain (found via DNS by ioc_aggregator.py) |

## Detection ideas (→ Phase 5)
- UA "NetSupport Manager": direct, low FP (unless the org uses NetSupport legitimately)
- URI /fakeurl.htm
- HTTP (not TLS) on port 443: protocol/port mismatch
- Request body starts with CMD=POLL
- DNS query for vadusa[.]xyz

## MITRE ATT&CK candidates
- T1219 Remote Access Software: NetSupport Manager abused as a RAT
- T1071.001 Web Protocols: HTTP C2
- T1571 Non-Standard Port (to verify): HTTP over 443
- T1573 Encrypted Channel: encrypted DATA inside HTTP

## Benign periodic baseline
- SMB to DC (10.2.28[.]2:445) at 903, 1803, 2703, 3603... s → every 900 s, Windows domain behaviour, not C2

## Comparison note
- NetSupport: one long connection, fixed 60 s beacon, no jitter
- WarmCookie: one new connection per check-in, ~6 s beacon, jittered
- Lumma: short burst, no beacon
