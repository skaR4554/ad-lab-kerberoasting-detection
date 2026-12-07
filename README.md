# Active Directory Attack & Detection Lab

**By Serdar Salif Bekir**

A self-built Active Directory lab used to simulate common attack techniques (password spraying, Kerberoasting, domain enumeration) and evaluate what a baseline Wazuh + Sysmon deployment actually detects, and what it misses.

## Why I built this

Most beginner security portfolios show offensive tooling in isolation. I wanted to go one step further: attack a real domain, then sit on the defensive side and see exactly what shows up in the logs, what doesn't, and why. The gaps turned out to be as informative as the detections.

## Architecture

| Host | Role | OS | IP |
|---|---|---|---|
| DC01 | Domain Controller | Windows Server 2022 | 192.168.56.10 |
| WIN11-CLIENT | Domain-joined workstation | Windows 11 Enterprise | 192.168.56.20 |
| WAZUH | SIEM (Wazuh 4.14, indexer + manager + dashboard) | Ubuntu Server | 192.168.56.30 |
| Kali | Attacker | Kali Linux | 192.168.56.40 |

All hosts isolated on a VirtualBox host-only network. Sysmon (SwiftOnSecurity config) feeds Windows telemetry into Wazuh agents on DC01 and the client.

## Summary of results

| Attack | Tool | Detected? | Notes |
|---|---|---|---|
| Password spraying | NetExec | ✅ Yes | Clustered 4625/4624 events |
| Kerberoasting | Impacket (`GetUserSPNs`) | ✅ Yes | Ticket used AES128, not RC4 — see write-up |
| Domain enumeration | BloodHound | ❌ No | Real detection gap — default Sysmon config excludes LDAP traffic |

A custom Wazuh rule was also written to flag RC4-encrypted Kerberos ticket requests (the classic Kerberoasting indicator), see [`wazuh-rules/local_rules.xml`](wazuh-rules/local_rules.xml).

## Full write-up

→ **[docs/writeup.md](docs/writeup.md)** — complete attack-by-attack breakdown with commands, screenshots, and detection logic.

## Tools used

Wazuh, Sysmon (SwiftOnSecurity config), Active Directory Domain Services, Impacket, NetExec, BloodHound, VirtualBox.

## What I'd add next

- Custom Sysmon/Wazuh rule to flag abnormal LDAP query volume (closing the BloodHound gap).
- Re-test Kerberoasting against an AES-only-restricted service account to confirm the RC4 rule fires as designed.
- Extend monitoring to a second domain-joined host for lateral movement detection.
