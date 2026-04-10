# The Broker Threat Incident Response
## Overview
A full incident response investigation of a multi-stage attack involving initial access, command and control (C2), credential theft, persistence, lateral movement, data access, and anti-forensics techniques.

The attacker leveraged social engineering, living-off-the-land binaries (LOLBins), credential dumping tools, and remote access software to compromise multiple systems and stage sensitive data for exfiltration.

**Analyst**
Shemar Boyd


---

## Enviroment
**Endpoints:** AS-PC1, AS-PC2  


## Attack Summary

- Initial Access: Malicious executable delivered via user interaction  
- Command & Control: External domains used for communication and payload staging  
- Credential Access: Registry hive dumping and in-memory credential theft  
- Persistence: Remote access tool, scheduled task, and backdoor account  
- Lateral Movement: RDP after failed WMIC and PsExec attempts  
- Data Access: Payroll data identified and staged  
- Exfiltration: Data archived using 7-Zip  
- Defense Evasion: Log clearing and reflective code loading  

---

## Section 1: Initial Access
**Analysis** The attacker gained initial access through a socially engineered payload disguised as a document (`Daniel_Richardson_CV.pdf.exe`). Execution via `explorer.exe` indicates user interaction, confirming a phishing-style delivery. The payload spawning `notepad.exe` suggests process masquerading or staging behavior to blend into legitimate system activity early in the attack chain.

**Initial Payload**
Daniel_Richardson_CV.pdf.exe

**SHA256 Hash**
48b97fd91946e81e3e7742b3554585360551551cbf9398e1f34f4bc4eac3a6b5

**Execution Method**
explorer.exe

**Spawned Process**
notepad.exe

**Command Line**
notepad.exe ""

---

## Section 2: Command & Control
**Analysis** Outbound communication to `cdn.cloud-endpoint.net` and `sync.cloud-endpoint.net` confirms active command and control (C2) and payload staging. The use of the initial payload process for network communication indicates it acted as both loader and beacon, enabling the attacker to maintain remote control and deliver additional tools post-compromise.

---


**C2 Domain**
cdn.cloud-endpoint.net

**Staging Domain**
sync.cloud-endpoint.net

**C2 Process**
Daniel_Richardson_CV.pdf.exe

---

## Section 3: Credential Access
**Analysis** The attacker performed offline credential dumping by exporting the `SAM` and `SYSTEM` registry hives. Staging these files in `C:\Users\Public\` demonstrates intent to extract password hashes for later use. Execution under the `sophie.turner` context confirms the attacker was operating within a compromised user session, likely leveraging those credentials for escalation or movement.


**Registry Hives Targeted**
SAM, SYSTEM

**Local Staging Path**
C:\Users\Public\

**Execution Identity**
sophie.turner

---

## Section 4: Discovery
**Analysis** Basic reconnaissance commands (`whoami.exe`, `net.exe view`, and group enumeration) indicate the attacker was mapping the environment to understand privileges, network resources, and potential targets. This phase is consistent with post-compromise situational awareness before lateral movement.


**User Context**
whoami.exe

**Network Enumeration**
net.exe view

**Privileged Group**
administrators

---

## Section 5: Persistence – Remote Tool
**Analysis** Deployment of **AnyDesk** provided the attacker with a reliable and stealthy persistence mechanism. Using `certutil` (a LOLBin) to download the tool avoided introducing obvious malware. Configuring unattended access with a known password (`intrud3r!`) and deploying across multiple hosts shows deliberate effort to maintain long-term access and redundancy.

**Remote Tool**
AnyDesk

**SHA256 Hash**
f42b635d93720d1624c74121b83794d706d4d064bee027650698025703d20532

**Download Method**
certutil

**Configuration File**
C:\Users\Sophie.Turner\AppData\Roaming\AnyDesk\system.conf

**Configured Password**
intrud3r!

**Deployment Hosts**
as-pc1, as-pc2, as-srv

---

## Section 6: Lateral Movement
**Analysis** The attacker attempted multiple remote execution methods (`WMIC`, `PsExec`) before successfully pivoting via RDP (`mstsc.exe`). This demonstrates adaptive behavior and fallback techniques. The movement path (`as-pc1 > as-pc2 > as-srv`) and use of valid credentials (`david.mitchell`) indicate credential reuse and successful privilege escalation within the environment.

---

**Failed Execution Methods**
WMIC.exe, PsExec.exe

**Target Host**
as-pc2

**Successful Method**
mstsc.exe

**Movement Path**
as-pc1 > as-pc2 > as-srv

**Compromised Account**
david.mitchell

**Account Activation**
/active:yes

**Performed By**
david.mitchell

---

## Section 7: Persistence – Scheduled Task
**Analysis** The creation of a scheduled task (`MicrosoftEdgeUpdateCheck`) combined with a renamed payload (`RuntimeBroker.exe`) reflects an attempt to blend malicious activity with legitimate system processes. The reuse of the original payload hash confirms the same binary was repurposed. The addition of a backdoor account (`svc_backup`) further ensured continued access even if other persistence methods were removed.

**Scheduled Task**
MicrosoftEdgeUpdateCheck

**Renamed Binary**
RuntimeBroker.exe

**SHA256 Hash**
48b97fd91946e81e3e7742b3554585360551551cbf9398e1f34f4bc4eac3a6b5

**Backdoor Account**
svc_backup

---

## Section 8: Data Access & Exfiltration
**Analysis** The attacker targeted high-value payroll data (`BACS_Payments_Dec2025.ods`). The presence of a lock file (`.~lock...`) confirms the document was actively opened or edited, not just viewed. Access originating from `as-pc2` shows where the data interaction occurred. Archiving the data into `Shares.7z` indicates preparation for exfiltration, a common staging technique prior to data transfer.

**Sensitive Document**
BACS_Payments_Dec2025.ods

**Editing Artifact**
.~lock.BACS_Payments_Dec2025.ods#

**Access Origin**
as-pc2

**Archive File**
Shares.7z

**Archive Hash**
6886c0a2e59792e69df94d2cf6ae62c2364fda50a23ab44317548895020ab048

---

## Section 9: Anti-Forensics & Memory Activity
**Analysis** The attacker attempted to evade detection by clearing logs (`security`, `system`) and using reflective code loading (`ClrUnbackedModuleLoaded`). The use of **SharpChrome** injected into `notepad.exe` demonstrates advanced, fileless credential theft techniques targeting browser-stored credentials. This highlights a shift from disk-based to memory-based execution to reduce forensic visibility.

**Logs Cleared**
security, system

**Reflective Loading ActionType**
ClrUnbackedModuleLoaded

**Memory-Based Tool**
SharpChrome

**Host Process**
notepad.exe

---

## Attack Flow Diagram

```mermaid
flowchart TD
    A[User opens Daniel_Richardson_CV.pdf.exe] --> B[explorer.exe launches payload]
    B --> C[Payload spawns notepad.exe]
    C --> D[C2 traffic to cdn.cloud-endpoint.net]
    C --> E[Payload staging from sync.cloud-endpoint.net]

    E --> F[Credential access via reg.exe save HKLM\\SAM and HKLM\\SYSTEM]
    F --> G[Credential files staged in C:\\Users\\Public\\]

    C --> H[Discovery commands executed]
    H --> H1[whoami.exe]
    H --> H2[net.exe view]
    H --> H3[net.exe localgroup administrators]

    C --> I[AnyDesk downloaded with certutil]
    I --> J[AnyDesk configured for persistence]
    J --> J1[Password set: intrud3r!]
    J --> J2[Installed on as-pc1, as-pc2, as-srv]

    C --> K[Failed lateral movement attempts]
    K --> K1[WMIC.exe]
    K --> K2[PsExec.exe]

    K --> L[Successful pivot via mstsc.exe]
    L --> L1[as-pc1]
    L1 --> L2[as-pc2]
    L2 --> L3[as-srv]

    L3 --> M[Administrator account activated]
    M --> M1[net.exe user Administrator /active:yes]

    L3 --> N[Scheduled task persistence created]
    N --> N1[MicrosoftEdgeUpdateCheck]
    N --> N2[RuntimeBroker.exe masquerading payload]
    N --> N3[Backdoor account: svc_backup]

    L3 --> O[Sensitive data accessed]
    O --> O1[BACS_Payments_Dec2025.ods]
    O --> O2[Editing artifact: .~lock.BACS_Payments_Dec2025.ods#]

    O --> P[Data archived]
    P --> P1[Shares.7z]

    L3 --> Q[Anti-forensics]
    Q --> Q1[security and system logs cleared]
    Q --> Q2[Reflective loading: ClrUnbackedModuleLoaded]
    Q --> Q3[SharpChrome loaded in notepad.exe]
```

## MITRE ATT&CK Mapping

| Tactic | Technique |
|--------|----------|
| Initial Access | T1204 – User Execution |
| Execution | T1059 – Command Execution |
| Persistence | T1053 – Scheduled Task |
| Credential Access | T1003 – OS Credential Dumping |
| Credential Access | T1555 – Credentials from Password Stores |
| Lateral Movement | T1021 – Remote Services |
| Defense Evasion | T1070 – Indicator Removal |
| Collection | T1005 – Data from Local System |
| Exfiltration | T1560 – Archive Collected Data |

---

## Key Takeaways

- Multi-stage attack spanning full kill chain  
- Combination of LOLBins and offensive tooling  
- Multiple credential theft techniques observed  
- Persistent access via remote tools and scheduled tasks  
- Data staging and archive-based exfiltration preparation  
- Use of memory-based execution and log clearing for evasion  

---

## Recommendations

- Monitor usage of:
  - reg.exe save
  - wevtutil.exe cl
  - certutil.exe
- Enable PowerShell logging and LSASS protection  
- Restrict RDP access and execution from user directories  
- Deploy detections for process injection and reflective loading  

---

