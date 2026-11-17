# Indicator of Compromise (IOC) Table

## Sample: Lumma Stealer (2026-01-31)

| IOC Type | Value | Why is it suspicious? |
| :--- | :--- | :--- |
| Victim IP | (10.1.21.58) | Infected internal machine |
| C2 Domain | whitepepper.su | Suspicious .su TLD used for C2 |
| C2 IP | 153.92.1.49 | Destination of malicious traffic |
| URI Path | /api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C&token=842e2802df0f0a06b4ed51f12f4387e761523b&description=&agent=Chrome HTTP/1.1 | Used by malware to check in/exfiltrate |
| User-Agent |  Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 | Fake/Future version of Chrome |
