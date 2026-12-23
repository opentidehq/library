[Catalogue](../README.md) / [Threat vectors](README.md)

# Scheduled tasks to execute binaries

*Threat vector · `threat::1.0` · version 4 · modified 2022-12-20 · TLP:CLEAR*

A threat actor can use scheduled tasks to execute binaries such as LOLBINs
or malware. LOLBINs is short for 'living off the land binaries', which
means that the threat actors often use native Windows binaries to try to
hide malicious activity.

A scheduled task to execute a binary is a way for an attacker to ensure 
that binaries of their choosing and with their settings are run
automatically at a specific time or on a regular basis. Scheduled tasks can
be set up to run a malicious binaries or LOLBINs in a number of ways, such
as through the use of the built-in task scheduler in Windows. Once the
scheduled task is created, it will run the specified binary at the
designated time. It is important to regularly check and disable any
suspicious scheduled tasks to protect against this type of attack.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Windows, Windows::Desktop, Remote Access, Web Servers |
| Actors | [Enterprise] HAFNIUM, HAFNIUM, [Enterprise] APT29, UNC2452, [Enterprise] FIN7, FIN7, [Enterprise] Gamaredon Group, Gamaredon Group |
| ATT&CK | [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) Scheduled Task/Job: Scheduled Task |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** An adversary has gained control over a Windows endpoint and has privileges
to create scheduled tasks.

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
| Leverage | Elevation of privilege<br>Dwelling | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Active or passive extended presence in the target, which performs adversarial operations continuously. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] HAFNIUM](https://attack.mitre.org/groups/G0125)<br>*also Operation Exchange Marauder, Silk Typhoon* | `att&ck::G0125` | att&ck | [HAFNIUM](https://attack.mitre.org/groups/G0125) is a likely state-sponsored cyber espionage group operating out of China that has been active since at least January 2021. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] Gamaredon Group](https://attack.mitre.org/groups/G0047)<br>*also IRON TILDEN, Primitive Bear, ACTINIUM, Armageddon and 4 more* | `att&ck::G0047` | att&ck | [Gamaredon Group](https://attack.mitre.org/groups/G0047) is a suspected Russian cyber espionage group that has targeted military, law enforcement, judiciary, non-profit, and non-governmental organizations in Ukraine since at least 2013. |
| Gamaredon Group | `misp::1a77e156-76bc-43f5-bdd7-bd67f30fbbbb` | misp | Unit 42 threat researchers have recently observed a threat group distributing new, custom developed malware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053.005`](https://attack.mitre.org/techniques/T1053/005) | Scheduled Task/Job: Scheduled Task | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/](https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/) |
| Public | 2 | [https://juggernaut-sec.com/scheduled-tasks/](https://juggernaut-sec.com/scheduled-tasks/) |
| Public | 3 | [https://redcanary.com/threat-detection-report/techniques/scheduled-task/](https://redcanary.com/threat-detection-report/techniques/scheduled-task/) |
| Public | 4 | [https://attack.mitre.org/techniques/T1053/005/](https://attack.mitre.org/techniques/T1053/005/) |
| Public | 5 | [https://redcanary.com/threat-detection-report/techniques/windows-command-shell/](https://redcanary.com/threat-detection-report/techniques/windows-command-shell/) |
| Public | 6 | [https://www.cynet.com/attack-techniques-hands-on/what-are-lolbins-and-how-do-attackers-use-them-in-fileless-attacks/](https://www.cynet.com/attack-techniques-hands-on/what-are-lolbins-and-how-do-attackers-use-them-in-fileless-attacks/) |
| Public | 7 | [https://www.sentinelone.com/blog/how-do-attackers-use-lolbins-in-fileless-attacks/](https://www.sentinelone.com/blog/how-do-attackers-use-lolbins-in-fileless-attacks/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `707bf160-5d78-42cc-85d3-e4831f62357c` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2022-12-14` |
| Modified | `2022-12-20` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
