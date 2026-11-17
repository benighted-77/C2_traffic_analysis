# Indicator of Compromise (IOC) Table

## Sample: Lumma Stealer (2026-01-31)

| IOC Type | Value | Why is it suspicious? |
| :--- | :--- | :--- |
| Victim IP | (10.1.21.58) | Infected internal machine |
| C2 Domain | whitepepper.su | Suspicious .su TLD used for C2 |
| C2 IP | 153.92.1.49 | Destination of malicious traffic |
| URI Path | /api/set?agent_id= | The static endpoint Lumma uses to check in |
| User-Agent |  Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 | Fake/Future version of Chrome |
