[Catalogue](../README.md) / [Threat vectors](README.md)

# Deletion of Windows Scheduled Task XML file

*Threat vector · `threat::1.0` · version 2 · modified 2022-12-20 · TLP:CLEAR*

When a scheduled task is created, different artifacts related to the task
are generated and stored in a XML file. This XML file contains all of the
information about the task, including the name, triggers, actions, and
other settings. In the xml code in the section "Actions" is stored a path
to the running task, for example “C:\Windows\System32\task.exe”. Threat
actors may delete the corresponding XML file to a scheduled task to hide
their activities on the system. Threat actors can delete the XML file
manually from C:\Windows\System32\Tasks folder or by using CMD or other
CLId/shells, bash, or PowerShell scripts.

Example for deletion of XML file with bash commands:

cd /mnt/c/Windows/System32/Tasks
rm taskname.xml

Example for deletion of XML file with PowerShell commands:

cd C:\Windows\System32\Tasks
Remove-Item taskname.xml

In cloud infrastructures threat actors are using command-line interface
(CLI) like CloudShell in Azure. 

Example: 

Navigate to the path where the XML file is stored and delete the file with
the command "del":

cd C:\Windows\System32\Tasks
del taskname.xml

Deleting the XML file will only remove the task from the Task Scheduler.
It will not uninstall any programs or delete any files that were associated
with the task.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Windows, Azure, AWS, Windows::Desktop, Remote Access, Web Servers |
| Actors | [Enterprise] HAFNIUM, HAFNIUM |
| ATT&CK | [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task<br>[`T1564`](https://attack.mitre.org/techniques/T1564) Hide Artifacts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** An adversary has gained control over a Windows endpoint and has privileges
to delete scheduled task XML file.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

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
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>this threat"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Tampering | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Azure | Microsoft Azure cloud platform |
| AWS | Amazon Web Services cloud platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] HAFNIUM](https://attack.mitre.org/groups/G0125)<br>*also Operation Exchange Marauder, Silk Typhoon* | `att&ck::G0125` | att&ck | [HAFNIUM](https://attack.mitre.org/groups/G0125) is a likely state-sponsored cyber espionage group operating out of China that has been active since at least January 2021. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. |
| [`T1564`](https://attack.mitre.org/techniques/T1564) | Hide Artifacts | Stealth | *No rule* | Adversaries may attempt to hide artifacts associated with their behaviors to evade detection. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/) |
| Public | 2 | [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/ove-item?view=powershell-7.3](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/ove-item?view=powershell-7.3) |
| Public | 3 | [https://www.geeksforgeeks.org/rm-command-linux-examples/](https://www.geeksforgeeks.org/rm-command-linux-examples/) |
| Public | 4 | [https://www.lifewire.com/delete-command-2625859](https://www.lifewire.com/delete-command-2625859) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `3c4d13c9-d40f-4f97-b8fa-607b6f7ad263` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-12-20` |
| Modified | `2022-12-20` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
