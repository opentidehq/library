[Catalogue](../README.md) / [Threat vectors](README.md)

# Scheduled task creation using Azure CloudShell

*Threat vector · `threat::1.0` · version 4 · modified 2022-12-20 · TLP:CLEAR*

Threat actors can use Azure CloudShell, which is accessible via the Azure
portal or the browser, to create scheduled tasks.

The path to the Action parameter of the scheduled task is set in the task.
Threat actors can also use the Azure CloudShell editor to edit and
visualize in a better format their code before deploying it.

For example, threat actors use "New-ScheduledTaskTrigger" cmdlet to create
a trigger for the new scheduled task and further "New-ScheduledTaskAction"
cmdlet to create a specific action for the task. In the end the 
"Register-ScheduledTask" cmdlet is used to create the scheduled task. 

$Trigger = New-ScheduledTaskTrigger -Daily -At &lt;time: hh:mm>
$Action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-File C:\Scripts\My_task_script.ps1"
Register-ScheduledTask -TaskName "My Task" -Trigger $Trigger -Action $Action -RunLevel Highest

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Azure, Remote Access, Windows::Desktop, Web Servers, Azure::Compute::Virtual Machines |
| ATT&CK | [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor has gained control over privileges to create scheduled tasks 
on a deployed resource using Azure CloudShell either via a browser or the
Azure portal.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Scheduled tasks to<br>maintain persistence in<br>registry +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Privileged<br>Identity Management Role<br>+4"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Dwelling<br>Elevation of privilege<br>Tampering | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Scheduled task creation using Azure CloudShell
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Azure - Gather Role<br>Information"}}
        thr5{{"Azure - Gather Resource<br>Data"}}
        thr25{{"Azure - Gather Application<br>Information"}}
        thr26{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr28{{"Spearphishing Link"}}
        thr29{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr7{{"Scheduled tasks to<br>maintain persistence in<br>registry"}}
        thr14{{"Azure - App registration<br>persistence"}}
        thr20{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr21{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr17{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr2{{"Azure - Privileged<br>Identity Management Role"}}
        thr3{{"Cloud IAM role assumption"}}
        thr13{{"Azure AD Connect abuse"}}
        thr23{{"Azure app registration -<br>privilege escalation"}}
        thr24{{"Azure - Principal<br>Impersonation"}}
    end
    subgraph lane6["Execution"]
        thr1{{"Scheduled task creation<br>using Azure CloudShell"}}
        thr6{{"Scheduled task<br>manipulation using Azure<br>CLI"}}
        thr8{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr10{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr11{{"Azure - Valid Credentials"}}
        thr12{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"Ghost logins attempts"}}
        thr22{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr9{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr30{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr16{{"Azure - Hijack Entra ID<br>Applications"}}
        thr19{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr18{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr6 -.->|"enabled"| thr1
    thr6 <-.->|"synergize"| thr7
    thr6 -->|"precedes"| thr8
    thr4 -->|"precedes"| thr9
    thr4 -->|"precedes"| thr10
    thr4 -->|"precedes"| thr3
    thr10 -.->|"enabled"| thr4
    thr10 -.->|"enabled"| thr11
    thr11 -->|"precedes"| thr9
    thr11 -->|"precedes"| thr12
    thr11 -->|"precedes"| thr13
    thr11 -->|"precedes"| thr14
    thr11 -->|"precedes"| thr8
    thr11 -->|"precedes"| thr15
    thr11 -->|"precedes"| thr16
    thr11 -->|"precedes"| thr17
    thr11 -->|"precedes"| thr18
    thr11 -->|"precedes"| thr19
    thr11 -->|"precedes"| thr20
    thr11 -->|"precedes"| thr21
    thr22 ==>|"implemented"| thr12
    thr13 -.->|"enabled"| thr11
    thr23 -->|"precedes"| thr14
    thr23 -.->|"enabled"| thr24
    thr23 -.->|"enabled"| thr11
    thr23 -.->|"enabled"| thr25
    thr24 -->|"precedes"| thr11
    thr24 -->|"precedes"| thr25
    thr22 ==>|"implemented"| thr15
    thr25 -.->|"enabled"| thr4
    thr25 -.->|"enabled"| thr26
    thr27 -.->|"enabled"| thr25
    thr28 -->|"precedes"| thr26
    thr29 -->|"precedes"| thr26
    thr12 -->|"precedes"| thr5
    thr30 -->|"precedes"| thr5
    thr29 -->|"precedes"| thr7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane8 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane9 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://learn.microsoft.com/en-us/azure/cloud-shell/overview](https://learn.microsoft.com/en-us/azure/cloud-shell/overview) |
| Public | 2 | [https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasktrigger?view=windowsserver2022-ps](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasktrigger?view=windowsserver2022-ps) |
| Public | 3 | [https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/register-scheduledtask?view=windowsserver2022-ps](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/register-scheduledtask?view=windowsserver2022-ps) |
| Public | 4 | [https://www.pdq.com/powershell/register-scheduledtask/](https://www.pdq.com/powershell/register-scheduledtask/) |
| Public | 5 | [https://learn.microsoft.com/en-us/azure/batch/jobs-and-tasks](https://learn.microsoft.com/en-us/azure/batch/jobs-and-tasks) |
| Public | 6 | [https://learn.microsoft.com/en-us/azure/cloud-shell/using-cloud-shell-editor](https://learn.microsoft.com/en-us/azure/cloud-shell/using-cloud-shell-editor) |
| Public | 7 | [https://attack.mitre.org/techniques/T1053/005/](https://attack.mitre.org/techniques/T1053/005/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `670504aa-cfb8-4d1f-a5ad-16193822085f` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2022-12-12` |
| Modified | `2022-12-20` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
