[Catalogue](../README.md) / [Threat vectors](README.md)

# VBS script creates a scheduled task

*Threat vector · `threat::1.0` · version 1 · modified 2025-07-08 · TLP:CLEAR*

Threat actors often use Visual Basic Scripting (VBS) to create scheduled
tasks on compromised Windows systems. VBS is a built-in scripting language
on Windows systems, making it an attractive choice for threat actors. It
allows the threat actors to execute code without relying on external tools
or binaries, reducing the risk of detection.    

Once executed by the victim, the VBScript establishes persistence on
infected machines by creating scheduled tasks and modifying the Windows
Registry.

### Creating a scheduled task using a VBS script

To create a scheduled task using VBS, threat actors typically follow the
steps provided below:
1. An initial VBS script creation - the attacker creates a VBS script that
contains the malicious code. This script can be embedded in an email
attachment, downloaded from a compromised website, or created locally on
the compromised system.  
2. The created VBS script uses `schtasks` - the VBS script uses the
`schtasks` to create a new scheduled task. The `SchTasks` command is a
built-in Windows utility that allows users to create, delete, and manage
scheduled tasks.
3. Task details: The VBS script specifies the task details, including the
task name, description, and the command or script to be executed.
4. Set a task trigger - the VBS script may set a task trigger, which defines
when the task should be executed. This can be a specific time, daily,
weekly, or on system startup.
5. A task preservation - the VBS scrip

### Some of the techniques used to achieve VBS persistence and
obfuscation

- Obfuscation: Threat actors often obfuscate their VBS scripts to evade
detection by security software. They use techniques like random variable
names, fake function calls or garbage code to hide the function of the
malicious code.  

- Scheduled task chaining: Threat actors create as tasks under the current
user or if allowed under SYSTEM to elevate privileges and maintain foothold
onto the system.  

### An example for a VBS script which creates a scheduled task

Below is given an example of a VBS (Visual Basic Scripting) script that
creates a scheduled task to run a command or application at a specified
time. This script uses the Windows Task Scheduler to schedule the task.  

```visualbasic

' Create a new task
Dim sch, task
Set sch = CreateObject("Schedule.Service")
sch.Connect()

' Define the task
Dim taskDefinition
Set taskDefinition = sch.CreateNewTask(0)

' Set task registration info
taskDefinition.RegistrationInfo.Description = "This is a test task created by VBS script"
taskDefinition.RegistrationInfo.Author = "Your Name"

' Set task principal (who runs the task)
Dim principal
Set principal = taskDefinition.Principal
principal.LogonType = 3 ' Interactive or 3 for S4U
principal.UserId = "NT AUTHORITY\SYSTEM" ' You can change this to a different user

' Set task trigger (when to run the task)
Dim trigger
Set trigger = taskDefinition.Triggers.Create(_
TaskTriggerType2.Daily)
trigger.StartTime = "08:00:00" ' 8 AM daily
trigger.Id = "DailyTrigger"

' Set task action (what to run)
Dim action
Set action = taskDefinition.Actions.Create(_
TaskActionType.Exec)
action.Path = "C:\Windows\System32\notepad.exe" ' Path to the application to run
action.Arguments = "" ' Arguments if any

' Register the task
Dim taskFolder
Set taskFolder = sch.GetFolder("\")
taskFolder.RegisterTaskDefinition "TestVBS Task", taskDefinition, 6, , , 3, , , task

```

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Windows, Customer Support, Windows::Desktop, Remote Access |
| Actors | [Enterprise] FIN7, FIN7, [Enterprise] Lazarus Group, Lazarus Group, [Enterprise] APT29, APT29 |
| ATT&CK | [`T1569.002`](https://attack.mitre.org/techniques/T1569/002) System Services: Service Execution<br>[`T1053`](https://attack.mitre.org/techniques/T1053) Scheduled Task/Job<br>[`T1082`](https://attack.mitre.org/techniques/T1082) System Information Discovery<br>[`T1005`](https://attack.mitre.org/techniques/T1005) Data from Local System<br>[`T1112`](https://attack.mitre.org/techniques/T1112) Modify Registry<br>[`T1053.005`](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs to entice an end user to execute VBScript loader to
gain an initial access to the system. Some of these techniques include
social engineering and targeted (spear-phishing) or mass-spread phishing
campaigns.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Attachment<br>+1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>this threat"])
        kc7(["Defense Evasion<br>HTML smuggling technique"])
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
    class kc3,kc7 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Impairement<br>Data Breach<br>Lose Capabilities | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Information Disclosure<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Customer Support | Customer support and helpdesk platforms |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053`](https://attack.mitre.org/techniques/T1053) | Scheduled Task/Job | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code. |
| [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. |
| [`T1569.002`](https://attack.mitre.org/techniques/T1569/002) | System Services: Service Execution | Execution | *No rule* | Adversaries may abuse the Windows service control manager to execute malicious commands or payloads. |
| [`T1112`](https://attack.mitre.org/techniques/T1112) | Modify Registry | Persistence, Defense Impairment | *No rule* | Adversaries may interact with the Windows Registry as part of a variety of other techniques to aid in defense evasion, persistence, and execution. |
| [`T1082`](https://attack.mitre.org/techniques/T1082) | System Information Discovery | Discovery | *No rule* | An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. |
| [`T1005`](https://attack.mitre.org/techniques/T1005) | Data from Local System | Collection | *No rule* | Adversaries may search local system sources, such as file systems, configuration files, local databases, virtual machine files, or process memory, to find files of interest and sensitive data prior to Exfiltration. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of VBS script creates a scheduled task
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Spearphishing Attachment"}}
        thr4{{"Spearphishing Link"}}
    end
    subgraph lane2["Persistence"]
        thr1{{"VBS script creates a<br>scheduled task"}}
    end
    subgraph lane3["Defense Evasion"]
        thr3{{"HTML smuggling technique"}}
    end
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    thr4 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Spearphishing Attachment](spearphishing-attachment.md) | sequence | A threat actor may use a delivery technique - for example spreading password protected documents which looks legitimate. This is a spear-phishing technique and the goal is a user interaction which leads to a payload execution and infection with a malware. |
| `succeeds` | [HTML smuggling technique](html-smuggling-technique.md) | sequence | In one of the malicious campaigns a threat actor used HTML smuggling to deliver a password-protected ZIP archive containing a VBScript loader for remote access capabilities. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://stackoverflow.com/questions/31549393/vbscript-for-creating-a-scheduled-task](https://stackoverflow.com/questions/31549393/vbscript-for-creating-a-scheduled-task) |
| Public | 2 | [https://www.picussecurity.com/resource/blog/picus-10-critical-mitre-attck-techniques-t1060-registry-run-keys-startup-folder](https://www.picussecurity.com/resource/blog/picus-10-critical-mitre-attck-techniques-t1060-registry-run-keys-startup-folder) |
| Public | 3 | [https://www.tek-tips.com/threads/create-scheduled-task-using-vbscript.1802745](https://www.tek-tips.com/threads/create-scheduled-task-using-vbscript.1802745) |
| Public | 4 | [https://www.itninja.com/question/vbscript-to-create-a-scheduled-task](https://www.itninja.com/question/vbscript-to-create-a-scheduled-task) |
| Public | 5 | [https://cloud.google.com/blog/topics/threat-intelligence/fin7-phishing-lnk](https://cloud.google.com/blog/topics/threat-intelligence/fin7-phishing-lnk) |
| Public | 6 | [https://www.virusbulletin.com/virusbulletin/2018/11/vb2018-paper-hacking-sony-pictures](https://www.virusbulletin.com/virusbulletin/2018/11/vb2018-paper-hacking-sony-pictures) |
| Public | 7 | [https://www.kaspersky.com/blog/operation-blockbuster/11407](https://www.kaspersky.com/blog/operation-blockbuster/11407) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `53ca52ed-a7e7-4094-95ec-b4ef522dc689` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-06-25` |
| Modified | `2025-07-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
