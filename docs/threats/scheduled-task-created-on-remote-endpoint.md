[Catalogue](../README.md) / [Threat vectors](README.md)

# Scheduled task created on remote endpoint

*Threat vector · `threat::1.0` · version 1 · modified 2022-12-15 · TLP:CLEAR*

Adversaries with access to the right credentials can create scheduled tasks 
remotely from an endpoint they control for malicious purposes, which often 
include outbound connections to attacker infrastructure, binary execution, 
achieve persistance or registry entry editing or creation, but in this case
the remote scheduled task achieves lateral movement. 

Adversaries can create and configure scheduled tasks on remote endpoints 
using either the task scheduler or PowerShell.

One example syntax used to create a new task on a remote computer is to 
use \computername

Examples: 

at \\computername time/interactive | /every: date, ... /next: date, ... command
at \\computername id/delete | /delete /yes

Run a scheduled task on a remote mashine using PowerShell, example:

schtasks /run /s ComputerName /tn “description”

Using the task Scheduler, as example: > "Connect to Another Computer", 
provide the IP address of the remote system and select "Connect as another 
user" > "Set User".

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Persistence |
| Surface | Windows, Windows::Desktop, Remote Access, Windows::Server, Web Servers |
| ATT&CK | [`T1053`](https://attack.mitre.org/techniques/T1053) Scheduled Task/Job<br>[`T1053.005`](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actor uses an already compromised Windows endpoint. Requires administrative 
credentials with permissions for remote task creation. Requires that
Windows firewall on the remote endpoint allows “Remote Scheduled Tasks 
Management”).

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>this threat"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
        kc16(["Exfiltration"])
        kc17(["Impact"])
        kc18(["Objectives"])
    end
    kc1 --> kc2
    kc2 --> kc3
    kc3 --> kc4
    kc4 --> kc5
    kc5 --> kc6
    kc6 --> kc7
    kc7 --> kc8
    kc9 --> kc10
    kc10 --> kc11
    kc11 --> kc12
    kc12 --> kc13
    kc13 --> kc14
    kc15 --> kc16
    kc16 --> kc17
    kc17 --> kc18
    lane1 --> lane2 --> lane3
    classDef phase fill:#f9fafb,stroke:#d0d5dd,color:#475467
    classDef focus stroke-width:3px
    class kc1,kc2,kc3,kc4,kc5,kc6,kc7,kc8,kc9,kc10,kc11,kc12,kc13,kc14,kc15,kc16,kc17,kc18 phase
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Dwelling<br>Infrastructure Compromise<br>Modify configuration<br>Software installation | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Modify configuration or services<br>Software installation or code modification |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Server | Microsoft Windows Server editions |
| Web Servers | HTTP servers and reverse proxies |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053`](https://attack.mitre.org/techniques/T1053) | Scheduled Task/Job | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code. |
| [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://devblogs.microsoft.com/scripting/weekend-scripter-use-powershell-to-otely-create-scheduled-task-and-folder/](https://devblogs.microsoft.com/scripting/weekend-scripter-use-powershell-to-otely-create-scheduled-task-and-folder/) |
| Public | 2 | [https://redcanary.com/threat-detection-report/techniques/scheduled-task/](https://redcanary.com/threat-detection-report/techniques/scheduled-task/) |
| Public | 3 | [https://www.action1.com/how-to-different-ways-to-create-scheduled-task-otely/](https://www.action1.com/how-to-different-ways-to-create-scheduled-task-otely/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d11bfb38-3a0c-4e38-a973-efa2da1e8a73` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-12-15` |
| Modified | `2022-12-15` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
