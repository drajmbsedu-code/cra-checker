# CRA-Checker Audit Report for 192.168.1.100
**Date:** 2026-12-05 10:15:05
**Tool Version:** 1.1

---

## Executive Summary
This report details the findings of a Cyber Resilience Act (CRA) compliance audit performed on the target system using CRA-Checker. The analysis is based on command outputs from the remote Linux server. Compliance verdicts are produced by deterministic, rule-specific checks; a local Ollama language model explains the verdicts and proposes remediations but does not decide compliance. For raw command outputs, please refer to the 'Raw Command Outputs' section.

### Disclaimer
This report is intended for informational purposes only and provides a preliminary assessment against a subset of CRA Annex I requirements. It is not a substitute for a comprehensive, professional security audit, and it is not CRA certification. All findings should be verified and acted upon by qualified security personnel.


---

## Compliance Summary
| Metric               | Value                                                 |
| :------------------- | :---------------------------------------------------- |
| Total Rules Audited  | 4                                         |
| Passed (PASS)        | 1                                      |
| Failed (FAIL)        | 1                                      |
| Errors (ERROR)       | 1                                      |
| Advisory (ADVISORY)  | 1                                   |
| Not Executed         | 0                               |
| **Resilience Score** | **N/A (1 rule(s) unassessed: ERROR or not executed)**                                   |


---

## Compliance Findings (deterministic)
The verdicts in this table are computed by the rule-specific checks in evaluator.py and cannot be changed by the language model.

| Verdict | CRA Clause | Severity | Rule ID | Rule Name | Command Executed | Evidence |
| :------ | :--------- | :------- | :------ | :-------- | :--------------- | :------- |
| FAIL | CRA Annex I Part I (2)(j) - Limit attack surfaces | critical | CRA-2.j-PORTS | Unnecessary Open Ports | ss -tulpn | Sockets listen on non-loopback addresses outside the allowed port list: 0.0.0.0:80 |
| PASS | CRA Annex I Part I (2)(a) - No known exploitable vulnerabilities | high | CRA-2.a-UNPATCHED | Unpatched Software | apt list --upgradable | The package manager reports no upgradable packages (based on the local package index; refresh it before trusting this result). |
| ERROR | CRA Annex I Part I (2)(d) - Protection from unauthorised access | critical | CRA-2.d-PASSWORDS-ROOT-SSH | Default/Null Passwords & Root SSH Login | grep -E 'Include\|Match\|PermitRootLogin' /etc/ssh/sshd_config<br>grep -E '^[^:]*::' /etc/shadow | Permission denied while collecting data; the rule could not be fully verified and must not be counted as compliant. |
| ADVISORY | CRA Annex I Part I (2)(j) - Limit attack surfaces | medium | CRA-2.j-RUNNING-SERVICES | Running Services | systemctl list-units --type=service --state=running | 1 running services were listed for manual review; no insecure legacy services were detected. |


---

## LLM Explanation (informational; verdicts above are authoritative)

RULE CRA-2.j-PORTS: Port 80 is listening on all interfaces (0.0.0.0). If this service is not required, disable it or restrict access with the firewall.
RULE CRA-2.a-UNPATCHED: The package index reports no upgradable packages. Refresh the index before trusting this result.
RULE CRA-2.d-PASSWORDS-ROOT-SSH: The shadow file could not be read with the current privileges, so empty-password accounts could not be checked. Re-run the audit with sufficient privileges; the evidence is insufficient.
RULE CRA-2.j-RUNNING-SERVICES: One service (apache2) is running. Review the list and disable the services you do not need.


---

## Raw Command Outputs (for detailed review)

### CRA-2.j-PORTS - Unnecessary Open Ports (CRA Annex I Part I (2)(j) - Limit attack surfaces)

#### Command Executed
```
ss -tulpn
```
**Command Source:** default

#### Standard Output
```
Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
tcp   LISTEN     0      128    0.0.0.0:80                      0.0.0.0:*
```
#### Standard Error
```
No stderr
```
**Verdict:** FAIL - Sockets listen on non-loopback addresses outside the allowed port list: 0.0.0.0:80


---

### CRA-2.a-UNPATCHED - Unpatched Software (CRA Annex I Part I (2)(a) - No known exploitable vulnerabilities)

#### Command Executed
```
apt list --upgradable
```
**Command Source:** debian

#### Standard Output
```
Listing...
```
#### Standard Error
```
No stderr
```
**Verdict:** PASS - The package manager reports no upgradable packages (based on the local package index; refresh it before trusting this result).


---

### CRA-2.d-PASSWORDS-ROOT-SSH - Default/Null Passwords & Root SSH Login (CRA Annex I Part I (2)(d) - Protection from unauthorised access)

#### Command Executed
```
grep -E 'Include|Match|PermitRootLogin' /etc/ssh/sshd_config
grep -E '^[^:]*::' /etc/shadow
```
**Command Source:** debian

#### Standard Output
```
PermitRootLogin no
```
#### Standard Error
```
grep: /etc/shadow: Permission denied
```
**Verdict:** ERROR - Permission denied while collecting data; the rule could not be fully verified and must not be counted as compliant.


---

### CRA-2.j-RUNNING-SERVICES - Running Services (CRA Annex I Part I (2)(j) - Limit attack surfaces)

#### Command Executed
```
systemctl list-units --type=service --state=running
```
**Command Source:** default

#### Standard Output
```
  UNIT                          LOAD   ACTIVE SUB     DESCRIPTION
  apache2.service                 loaded active running   The Apache HTTP Server

```
#### Standard Error
```
No stderr
```
**Verdict:** ADVISORY - 1 running services were listed for manual review; no insecure legacy services were detected.


---
