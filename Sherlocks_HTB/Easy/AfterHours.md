# AfterHours — DFIR Write-up

> Network Forensics · Windows Endpoint Forensics · Incident Response
```text
https://labs.hackthebox.com/achievement/sherlock/2780116/1973
```

## 1. Overview

AfterHours investigates the compromise of WEB-01, an IIS server hosting the Rookline SupplierPortal. The investigation combines packet capture analysis with Windows artifacts collected using KAPE.

## 2. Evidence and tools

- `capture.pcapng` — network traffic
- `web01-kape/` — endpoint artifacts, scheduled tasks, registry and event logs
- Wireshark, TShark, grep, iconv

## 3. Initial access

The first suspicious HTTP/2 requests targeted `172.16.176.10`, including a request to `/WEB~1.CON`. The lab accepted `CVE-2026-145705` for this stage. This identifier is recorded as a lab answer, not an independently verified vulnerability reference.

The exposed configuration revealed the dispatch export directory:

```text
C:\ProgramData\Rookline\Dispatch\Exports
```

Later requests originated from `172.16.176.207` and contained URL-encoded ASP.NET/VB.NET code. These requests were consistent with an attempt at server-side code execution. The exact CVE for this second stage was not independently confirmed.

## 4. Reverse shell

WEB-01 opened a reverse shell using `powershell.exe` to `172.16.176.207:4444`.

Wireshark filter for outbound connection attempts:

```wireshark
ip.src == 172.16.176.10 && ip.dst == 172.16.176.207 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

Identify the TCP stream:

```bash
tshark -r capture.pcapng -Y 'tcp.port == 4444' \
  -T fields -e tcp.stream | sort -u
```

Result: `17`.

Extract the conversation:

```bash
tshark -r capture.pcapng -q -z follow,tcp,ascii,17 > stream17.txt
```

## 5. Database discovery and data collection

The intruder inspected `web.config`, revealing a SQL Express database named `RooklineDispatch` using integrated authentication. The observed SQL query was:

```sql
SELECT COUNT(*) FROM dbo.Shipments;
```

The query returned **120 shipment records** (a count, not 120 individual rows in the query response).

The intruder also inspected `dispatch-manifest.csv` and calculated its SHA-256 hash:

```text
B2225DEA00BFCEF9D56A57022904CD5D9975AA0E6A3F7DD744B4C283141CA80E
```

## 6. Scheduled task hijacking

Search the reverse shell transcript for relevant artifacts:

```bash
grep -iE -C 10 'schtasks|ScheduledTask|TaskPath|TaskName|\.ps1' stream17.txt
```

The intruder identified the existing maintenance script:

```text
C:\ProgramData\Rookline\Dispatch\Jobs\manifest-health.ps1
```

The original script generated a JSON health report containing the manifest hash and shipment count. An ACL inspection revealed that `IIS APPPOOL\SupplierPortal` had `Modify, Synchronize` permissions on the script.

The intruder appended code that attempted to transfer the manifest to an external HTTP endpoint and record successful transfers. The modified script's observed SHA-256 was:

```text
48F0CB74D217CEEB5104C5E8C9FB39F9617EC8CB65D81D78C99E14A6E334BF1F
```

### Endpoint artifact analysis

The TCP stream did not reveal the full task name. Switching to KAPE artifacts resolved this gap.

From `web01-kape/`:

```bash
find C/Windows/System32/Tasks/Rookline -type f
```

The task path was:

```text
\Rookline\Dispatch\Manifest Health
```

Inspect its XML configuration (UTF-16 if applicable):

```bash
iconv -f UTF-16 -t UTF-8 \
  'C/Windows/System32/Tasks/Rookline/Dispatch/Manifest Health' \
  | grep -iE 'UserId|Principal|RunLevel|LogonType|Command|Arguments'
```

The reported `UserId` was `S-1-5-18`, corresponding to **NT AUTHORITY\SYSTEM**.

This creates a privilege boundary violation: a web application identity can modify a script executed by a SYSTEM scheduled task. Actual privileged execution should be corroborated with Task Scheduler and Sysmon logs.

## 7. Data exfiltration and transfer state

The observed destination was `172.16.176.207:8088`, with URI `/api/v1/dispatch`. The appended code used HTTP POST with content type `text/csv`.

After an HTTP 200 response, the script records the manifest SHA-256 in:

```text
C:\ProgramData\Rookline\Dispatch\Reports\manifest-sync.state
```

This state file prevents repeated transfers of an unchanged manifest. It was also present in the KAPE directory listing.

To inspect the collected state file:

```bash
cat C/ProgramData/Rookline/Dispatch/Reports/manifest-sync.state
```

Compare its contents with the manifest hash and the HTTP response in the PCAP to corroborate successful transfer.

## 8. Indicators and findings

| Indicator | Value |
| --- | --- |
| Victim | `172.16.176.10` |
| Later attacker IP | `172.16.176.207` |
| Reverse shell process | `powershell.exe` |
| Reverse shell port | `4444` |
| TCP stream | `17` |
| Shipment count | `120` |
| Transfer port | `8088` |
| Transfer URI | `/api/v1/dispatch` |
| Modified script | `manifest-health.ps1` |
| Scheduled task | `\Rookline\Dispatch\Manifest Health` |
| Task account | `NT AUTHORITY\SYSTEM` |
| Transfer state file | `manifest-sync.state` |

## 9. MITRE ATT&CK mapping

| Technique | ID | Evidence / qualification |
| --- | --- | --- |
| PowerShell | T1059.001 | Observed reverse shell commands |
| Scheduled Task/Job: Scheduled Task | T1053.005 | Existing task's script was modified |
| Exploit Public-Facing Application | T1190 | Suspicious IIS requests consistent with exploitation |
| Data from Local System | T1005 | Inspection of local CSV exports |

## 10. Detection and remediation

- Investigate Sysmon process creation, network connection and file creation events.
- Correlate TaskScheduler Operational events with execution of the maintenance script.
- Review PowerShell Operational logs for script block logging where available.
- Preserve the original evidence and compare script hashes against a trusted baseline.
- Remove unnecessary write permissions from the application pool identity.
- Restore the maintenance script from a trusted copy and investigate outbound traffic.
- Patch affected IIS components after validating the applicable vulnerability.

## 11. Lessons learned

The key lesson is to pivot between network and endpoint evidence. The PCAP revealed the reverse shell and script modification, while KAPE exposed the scheduled task identity and its execution account. A legitimate scheduled task is not necessarily safe when its script is writable by a less privileged identity.

## Scope and limitations

This write-up is based on the lab outputs and directory listing available during the investigation. The raw PCAP, task XML and EVTX files were not independently reprocessed for this write-up. Exact event timestamps, the first attacker's IP and the second CVE are omitted because they were not confirmed in the available evidence. No screenshots are included.
