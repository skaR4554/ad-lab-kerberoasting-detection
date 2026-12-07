# Active Directory Attack & Detection Lab — Full Write-Up

**Author:** Serdar Salif Bekir

## Contents
1. [Architecture](#architecture)
2. [Setup Summary](#setup-summary)
3. [Attack 1 — Password Spraying](#attack-1--password-spraying)
4. [Attack 2 — Kerberoasting](#attack-2--kerberoasting)
5. [Attack 3 — BloodHound Enumeration](#attack-3--bloodhound-enumeration)
6. [Custom Detection Rule](#custom-detection-rule)
7. [What I'd Do Next](#what-id-do-next)

---

## Architecture

| Host | Role | OS | IP | Notes |
|---|---|---|---|---|
| DC01 | Domain Controller | Windows Server 2022 Standard (Desktop Experience) | 192.168.56.10 | Domain: `lab.local` |
| WIN11-CLIENT | Domain-joined workstation | Windows 11 Enterprise Evaluation | 192.168.56.20 | |
| WAZUH | SIEM | Ubuntu Server 26.04, Wazuh 4.14 (indexer + manager + dashboard, all-in-one) | 192.168.56.30 | |
| Kali | Attacker | Kali Linux (current) | 192.168.56.40 | NetExec, Impacket, BloodHound |

All four hosts run in VirtualBox on a single physical machine (16 GB RAM, Ryzen 7 3750H), connected via a host-only network in addition to individual NAT adapters for internet access. Domain controllers and clients run Sysmon with the [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config) configuration, feeding into Wazuh agents.

**Test accounts created in AD:**
| Account | Purpose | Password strength |
|---|---|---|
| jsmith | Standard user | Weak (`Summer2026!`) |
| mjones | Standard user | Weak (`Welcome1!`) |
| svc_sql | Service account (SPN: `MSSQLSvc/dc01.lab.local:1433`) | Stronger, Kerberoasting target |

## Setup Summary

The domain was built from a clean Windows Server 2022 install, promoted to a new forest (`lab.local`), with a dedicated OU (`LabUsers`) holding the test accounts above. The Windows 11 client was joined to the domain. Wazuh was deployed as a standalone all-in-one install, and both DC01 and the client were enrolled as agents, each with Sysmon installed and its event channel added to the agent's log collection config. On DC01, the **Kerberos Service Ticket Operations** audit subcategory was explicitly enabled, since it's off by default and is required to see 4769 events.

## Attack 1 — Password Spraying

**Goal:** test whether weak, reused passwords across the domain would be both exploitable and visible in the logs.

**Command (from Kali):**
```bash
netexec smb 192.168.56.10 -u /tmp/users.txt -p /tmp/passwords.txt --continue-on-success
```

**Result:**
- `jsmith:Summer2026!` → success
- `mjones:Welcome1!` → success
- `svc_sql` → failed against all three guessed passwords (its real password wasn't in the list)

![NetExec spray results](../screenshots/Screenshot_2026-12-07_143013.png)

**Detection:** In Wazuh, filtering `agent.name: DC01` and searching `4625` over the attack window returned **10 failed-logon events**, clustered within a span of about a minute and a half, matching the multiple wrong guesses across all three accounts.

![Wazuh 4625 dashboard](../screenshots/Screenshot_2026-12-07_143522.png)

![Wazuh 4625 events](../screenshots/Screenshot_2026-12-07_143628.png)

The two successful logins also appear clearly when filtering on `4624`:

![Wazuh 4624 success events](../screenshots/Screenshot_2026-12-07_143637.png)

**Takeaway:** a tight cluster of 4625 events against multiple accounts in a short window is the clearest spray signature. Two of three accounts fell to a three-password guess list, which is itself the finding: weak passwords on standard user accounts remain the easiest initial-access vector, and a basic threshold alert on 4625 volume would have caught this immediately.

## Attack 2 — Kerberoasting

**Goal:** request a Kerberos service ticket for the `svc_sql` account (which has an SPN set) and check whether the Wazuh/Sysmon setup flags it.

**Command (from Kali, using the jsmith credentials confirmed valid above):**
```bash
impacket-GetUserSPNs lab.local/jsmith:Summer2026! -dc-ip 192.168.56.10 -request
```

**Result:** a Kerberos ticket hash was successfully retrieved for `svc_sql` (SPN `MSSQLSvc/dc01.lab.local:1433`).

![Impacket Kerberoasting output](../screenshots/Screenshot_2026-12-07_144140.png)

**Detection:** filtering `agent.name: DC01` for event ID `4769` showed the matching service ticket request.

![Wazuh 4769 dashboard](../screenshots/Screenshot_2026-12-07_144718.png)

![Wazuh 4769 event list](../screenshots/Screenshot_2026-12-07_144826.png)

**Important technical detail:** expanding the event showed the ticket's encryption type was `0x12` (**AES128**), not the `0x17` (RC4) most Kerberoasting tutorials assume.

![Wazuh 4769 event detail - ticket encryption type 0x12](../screenshots/Screenshot_2026-12-07_145001.png)

This is because modern Active Directory domains (Server 2016+) support AES by default unless an account is explicitly restricted to RC4. The attack still succeeded, Kerberoasting works against AES tickets too, but an AES-encrypted hash is dramatically more resistant to offline cracking than an RC4 one. This matters for a write-up: it shows the encryption type field isn't cosmetic, it changes the real-world risk of the finding.

## Attack 3 — BloodHound Enumeration

**Goal:** enumerate the full domain structure (users, groups, computers, ACLs, sessions, trusts) via BloodHound's collector, and check whether this activity is visible to the deployed monitoring.

**Command (from Kali):**
```bash
bloodhound-python -u jsmith -p 'Summer2026!' -d lab.local -dc dc01.lab.local -ns 192.168.56.10 -c All
```

**Result:** the collector found 1 domain, 2 computers, 7 users, 52 groups, 2 GPOs, 2 OUs, and 19 containers. One detail worth noting: the tool logged a warning that it failed to get a Kerberos TGT due to a DNS resolution issue (`dc01.lab.local:88`), and fell back to NTLM authentication. The enumeration still completed successfully despite this.

![BloodHound collection run](../screenshots/Screenshot_2026-12-07_145358.png)

**Detection attempt:** searched Wazuh for Sysmon network-connection events (`data.win.system.eventID: "3"`) from DC01 over the full collection window. **Result: zero matches.**

![No matching Wazuh events for LDAP traffic](../screenshots/Screenshot_2026-12-07_162322.png)

**This is a real detection gap, not a failed attack.** The SwiftOnSecurity Sysmon configuration deliberately excludes common, high-volume traffic patterns — including routine LDAP queries on port 389 — to avoid flooding the log with normal Active Directory chatter. The trade-off is that an attacker enumerating the entire domain structure via LDAP, exactly what BloodHound does, produces no network-connection telemetry under this configuration.

**What would close this gap:**
- A custom Sysmon network rule specifically including port 389/636 traffic (at the cost of added log volume).
- Native Windows **Directory Service Access** auditing, which logs object-level LDAP reads.
- A dedicated AD-auditing tool built for this purpose.

## Custom Detection Rule

A custom Wazuh rule was written to flag the classic (RC4) Kerberoasting indicator directly:

```xml
<group name="local,windows,kerberos,">

  <rule id="100100" level="12">
    <if_sid>60130</if_sid>
    <field name="win.system.eventID">^4769$</field>
    <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
    <description>Possible Kerberoasting: RC4-encrypted service ticket requested for $(win.eventdata.serviceName)</description>
    <mitre>
      <id>T1558.003</id>
    </mitre>
    <options>no_full_log</options>
  </rule>

</group>
```

![Custom rule loaded in local_rules.xml](../screenshots/Screenshot_2026-12-07_213056_1.png)

The rule extends Wazuh's base Windows Security ruleset (rule 60130, which covers 4769 among other IDs) and fires specifically when the requested ticket's encryption type is RC4 (`0x17`), the highest-risk case, since those hashes are far easier to crack offline than AES ones. The rule loaded cleanly with no XML errors (confirmed via `ossec.log` after restarting the manager).

**Note:** because this lab's domain defaults to AES128 for service tickets (see Attack 2), this rule did not fire during live testing here. It's included as a demonstration of writing targeted detection logic around a specific, high-risk variant of an attack, not as a live-fired alert in this environment. A more complete version would also flag AES-encrypted requests at a lower severity, since the request pattern itself (an unusual account requesting a service ticket) is still suspicious regardless of encryption type.

## What I'd Do Next

- Write a second rule covering AES-encrypted Kerberoasting requests at a lower alert level, so the detection isn't entirely dependent on RC4 being present.
- Close the LDAP enumeration gap with a custom Sysmon network-connection rule for port 389/636.
- Test against a hardened domain (RC4 disabled, SMB signing enforced, anonymous SMB sessions blocked) to see how detection coverage changes against a more realistic target.
- Add a second compromised workstation to test lateral movement detection, not just initial-access and credential-access techniques.
