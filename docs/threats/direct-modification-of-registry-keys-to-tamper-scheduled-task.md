[Catalogue](../README.md) / [Threat vectors](README.md)

# Direct modification of registry keys to tamper scheduled task

*Threat vector · `threat::1.0` · version 1 · modified 2025-06-02 · TLP:CLEAR*

Direct modification of registry keys to tamper with scheduled tasks
involves altering the Windows Registry to manipulate or disable scheduled
tasks. 

Scheduled tasks are stored in the Windows Registry, and modifying these
registry keys can allow an attacker to:

- Disable or modify existing tasks: by changing the registry keys
associated with a scheduled task, an attacker can prevent the task from
running or alter its behavior.
- Create new malicious tasks: An attacker can add new registry keys
to create a malicious scheduled task that runs without the user's
knowledge.
- Elevate privileges: modifying registry keys can allow an attacker
to escalate privileges, enabling them to execute tasks with higher
privileges.

The registry keys which involved in scheduled tasks could be:

```
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache

```
This key contains subkeys for each scheduled task, including:

- Tasks: Stores information about each task, such as the task name,
description, and execution settings.
- Boot: Stores information about tasks that run at boot time.
- Logon: Stores information about tasks that run at logon time.

### Modifying registry keys to tamper with scheduled tasks

To modify registry keys and tamper with scheduled tasks, an attacker
would typically follow these steps:

  - Access the Registry Editor: The attacker would need to access the
  Windows Registry Editor (Regedit.exe) with administrative privileges.
  - Navigate to the scheduled task registry key. 
  The attacker would navigate to the registry key:
  `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache key`.
  - Identify the target task: The attacker would identify the subkey
  associated with the scheduled task they want to modify or disable.
  - Modify the registry key: The attacker would modify the registry
  key to change the task's behavior, such as changing the execution
  settings or disabling the task.  

### Examples of registry key modifications

Some examples of registry key modifications that can tamper
with scheduled tasks include:

- Disabling a task: Setting the Enabled value to 0 in the task's subkey.
- Changing the task's execution settings: Modifying the Actions or Triggers
values in the task's subkey.
- Creating a new malicious task: Adding a new subkey with malicious
settings, such as executing a malicious executable.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Persistence |
| Surface | Windows, Windows::Desktop |
| Actors | [Enterprise] HAFNIUM, HAFNIUM, [Enterprise] APT28, APT28, [Enterprise] Lazarus Group, Lazarus Group |
| ATT&CK | [`T1112`](https://attack.mitre.org/techniques/T1112) Modify Registry<br>[`T1543`](https://attack.mitre.org/techniques/T1543) Create or Modify System Process<br>[`T1543.003`](https://attack.mitre.org/techniques/T1543/003) Create or Modify System Process: Windows Service<br>[`T1053.005`](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs an Admin Windows System level to a target
endpoint in order to perform direct modification of the registries.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Attachment"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Business disruption<br>Impairement<br>Lose Capabilities<br>Operating costs | Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Increased operating costs |
| Leverage | Infrastructure Compromise<br>Tampering<br>Modify configuration | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Modify configuration or services |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] HAFNIUM](https://attack.mitre.org/groups/G0125)<br>*also Operation Exchange Marauder, Silk Typhoon* | `att&ck::G0125` | att&ck | [HAFNIUM](https://attack.mitre.org/groups/G0125) is a likely state-sponsored cyber espionage group operating out of China that has been active since at least January 2021. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. |
| [`T1112`](https://attack.mitre.org/techniques/T1112) | Modify Registry | Persistence, Defense Impairment | *No rule* | Adversaries may interact with the Windows Registry as part of a variety of other techniques to aid in defense evasion, persistence, and execution. |
| [`T1543`](https://attack.mitre.org/techniques/T1543) | Create or Modify System Process | Persistence, Privilege Escalation | *No rule* | Adversaries may create or modify system-level processes to repeatedly execute malicious payloads as part of persistence. |
| [`T1543.003`](https://attack.mitre.org/techniques/T1543/003) | Create or Modify System Process: Windows Service | Persistence, Privilege Escalation | *No rule* | Adversaries may create or modify Windows services to repeatedly execute malicious payloads as part of persistence. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Direct modification of registry keys to tamper scheduled task
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr3{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Persistence"]
        thr1{{"Direct modification of<br>registry keys to tamper<br>scheduled task"}}
        thr2{{"Scheduled tasks to<br>maintain persistence in<br>registry"}}
    end
    thr2 ==>|"implemented"| thr1
    thr3 -->|"precedes"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [Scheduled tasks to maintain persistence in registry](scheduled-tasks-to-maintain-persistence-in-registry.md) | atomicity | Direct access and modification of the Windows registry can tamper or create a new scheduled task. Threat actors use this technique usually to hide their activities and to establish persistent to the system. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://cybersecuritynews.com/hackers-modifying-registry-keys](https://cybersecuritynews.com/hackers-modifying-registry-keys) |
| Public | 2 | [https://ipurple.team/2024/01/03/scheduled-task-tampering](https://ipurple.team/2024/01/03/scheduled-task-tampering) |
| Public | 3 | [https://cyberbuff.github.io/TheAtomicPlaybook/tactics/execution/T1053.005.html](https://cyberbuff.github.io/TheAtomicPlaybook/tactics/execution/T1053.005.html) |
| Public | 4 | [https://github.com/netero1010/GhostTask](https://github.com/netero1010/GhostTask) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `efe13bd7-c621-423b-b226-9b536766a252` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-05-22` |
| Modified | `2025-06-02` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
