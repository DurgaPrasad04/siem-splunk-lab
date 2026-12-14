# SIEM Home Lab: Windows Authentication Monitoring with Splunk

A small SOC-style lab that collects Windows Security logs in Splunk Enterprise, generates failed and successful logons for a low-privilege account, and documents detection and evidence.

## Objective
Ingest Windows event logs into a SIEM, simulate suspicious authentication activity, build detections, and write up the evidence the way a SOC analyst would.

## Lab setup
| Component | Details |
|---|---|
| SIEM | Splunk Enterprise 10.4.3 |
| Monitored host | Windows laptop (WORKGROUP) |
| Log source | WinEventLog:Security, index `windows` |
| Test account | `SOC_project` (standard, non-admin user) |
| Attacker machine | Kali Linux VM, 192.168.192.128 (VMware NAT) |
| Remote access | OpenSSH Server on the Windows host (192.168.192.1 on VMnet8) |

## What was done
1. Forwarded Windows Security logs to Splunk and verified ingestion.
2. Created the low-privilege user `SOC_project` (Event 4720 captured).
3. Generated successful and failed local logons (Logon Type 2).
4. Built searches, a dashboard panel and a scheduled alert in Splunk.
5. Documented findings in [report.md](report.md).

## Key findings
- **4720** logged when the test account was created (2026-11-01 16:48:56).
- Local failed logons (4625) showed Sub Status `0xC000006A` (valid username, wrong password), Logon Type 2, source `127.0.0.1`.
- **Remote SSH from Kali:** the OpenSSH operational log attributes every attempt to `192.168.192.128`. Across two runs (2026-12-12 and 2026-12-13): 18 failed SSH logins (12 for `SOC_project`, 6 for the non-existent user `fakeuser`) and 3 accepted logins. Each failure burst ends with a success, the brute-force-then-success pattern.
- The Windows Security log recorded matching events at the same seconds (4625 with Logon Type 8 and Sub Status `0xc000006a`; 4624 with Logon Type 8 for the accepted logins), but **showed no source IP for SSH logons**. The two logs were correlated by timestamp to attribute the activity to Kali.
- **Unknown-user attempts** (`fakeuser`) were logged in the Security log under the account name `NOUSER` with Sub Status `0xc0000064` (user does not exist), versus `0xc000006a` (valid user, wrong password) for `SOC_project`. This difference lets a SOC separate password guessing against a real account from username guessing.
- No 4732 or 4672 events for the account, consistent with a non-privileged user.

## Lessons learned
- A single log source can miss key fields. Windows Security events did not carry the SSH source address, so the OpenSSH operational log was needed.
- Splunk Enterprise Trial expired during the lab and daily-volume warnings blocked searching, so evidence for the Kali test was collected with PowerShell (`Get-WinEvent`) from the same logs. See `powershell-evidence-commands.ps1`.

## MITRE ATT&CK mapping
| Technique | ID | Status |
|---|---|---|
| Brute Force | T1110 | Observed (repeated failed SSH passwords) |
| Valid Accounts | T1078 | Observed (accepted password after failures) |
| Create Account | T1136.001 | Event 4720 observed |
| Remote Services: SSH | T1021.004 | Observed (source 192.168.192.128) |

## Detections
See [splunk-queries.spl](splunk-queries.spl) for all searches, including the brute-force alert (3+ failed logons in 5 minutes).

## Roadmap
- [x] Kali to Windows SSH test (source IP confirmed in the OpenSSH log)
- [ ] Re-run the searches in Splunk once the license issue is resolved
- [ ] Hydra brute-force simulation
- [ ] Add Sysmon logs
- [ ] Screenshot of triggered alert

## Screenshots
Hostnames, personal account names and file paths are redacted.

**1. Account creation (Event 4720)**
![Account created](screenshots/01-account-created-4720.png)

**2. Failed and successful logons in Splunk (local activity)**
![Failed vs successful logons](screenshots/02-failed-vs-successful-logons-alert.png)

**3. Failed logon detail (4625, Sub Status 0xC000006A)**
![Failed logon detail](screenshots/03-failed-logon-detail.png)

**4. Windows Security events during the Kali SSH test**
![Kali SSH: Security events](screenshots/04-kali-security-events.png)

**5. OpenSSH log showing the Kali source IP (192.168.192.128)**
![Kali SSH: OpenSSH log](screenshots/05-kali-openssh-log.png)

**6. Unknown user attempts logged as NOUSER (0xc0000064)**
![Unknown user](screenshots/06-kali-nouser-0xc0000064.png)

**7. Saved dashboard panel: failed vs successful logons (Splunk)**
![Dashboard panel](screenshots/07-dashboard-failed-vs-successful.png)

**8. Splunk search for the test account (4624/4625)**
![Splunk events](screenshots/08-splunk-events-soc-project.png)

**9. Failed logon with the Subject section**
![Failed logon subject detail](screenshots/09-failed-logon-subject-detail.png)

**10. Timeline of SSH attempts from Kali (chart drawn from the OpenSSH log timestamps, not a screenshot)**
![SSH attack timeline](screenshots/10-ssh-attack-timeline.png)

## Recommendations
Account lockout policy, MFA, key-based SSH with password login disabled, firewall restrictions on port 22.
