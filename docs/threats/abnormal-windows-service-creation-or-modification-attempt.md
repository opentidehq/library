[Catalogue](../README.md) / [Threat vectors](README.md)

# Abnormal Windows service creation or modification attempt

*Threat vector · `threat::1.0` · version 1 · modified 2024-05-23 · TLP:CLEAR*

A threat actor may attempt to create Windows services in order to start and
run software or scripts that allow the threat actor to perform actions that
controlling a Windows service allows to perform.   

This may include: Establishing persistence, runnning cryptominers, 
communicating with command&control, launching remote actions or moving 
laterally.  

Persistence using Windows service creation may be achieved in many ways, 
see TVMs chained from this one.   

Threat actors may try to evade detection by using well-known service names 
or names that very closely resemble something that would look legit on a 
Windows platform. For example  "WinHTTP Web Proxy Auto-Discovery" or 
"TCP/IP NetBIOS Help" [CRN-01]  

Some other example for creation/change of the current state of a service
may appaear on a DC (Domain Controller). For example, events in the
EventLog with ids: 7036, 7040, 7045 and 4697 indicate some of the possible
creation or modification of services on a DC.  

Creation or modification of a service on the system may lead to
altering in the binaries and registries of the affected system.
Such changes/modifications can also interfere with the other
processes related to other services on the system. Each service
has so called threads or sub-processes related to the main one.
A change in one service or its thread can impact or compromise
some of the related ones.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Persistence |
| Surface | Windows, Active Directory, Windows::Desktop, Remote Access, Windows::Server, Web Servers |
| Actors | [Enterprise] Deep Panda, APT19, [Enterprise] APT32, APT32, [Enterprise] APT38, Lazarus Group, [Enterprise] APT41, APT41 |
| ATT&CK | [`T1543.003`](https://attack.mitre.org/techniques/T1543/003) Create or Modify System Process: Windows Service<br>[`T1112`](https://attack.mitre.org/techniques/T1112) Modify Registry<br>[`T1055`](https://attack.mitre.org/techniques/T1055) Process Injection |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** An attacker has already compromised a Windows endpoint.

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
| Impact | Nuisance<br>Impairement<br>Lose Capabilities | Small and mostly inconsequential to day to day operations, but noticed.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Modify configuration<br>Tampering | Modify configuration or services<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Server | Microsoft Windows Server editions |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Deep Panda](https://attack.mitre.org/groups/G0009)<br>*also Shell Crew, WebMasters, KungFu Kittens, PinkPanther and 1 more* | `att&ck::G0009` | att&ck | [Deep Panda](https://attack.mitre.org/groups/G0009) is a suspected Chinese threat group known to target many industries, including government, defense, financial, and telecommunications. |
| APT19 | `misp::066d25c1-71bd-4bd4-8ca7-edbba00063f4` | misp | Adversary group targeting financial, technology, non-profit organisations. |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] APT41](https://attack.mitre.org/groups/G0096)<br>*also Wicked Panda, Brass Typhoon, BARIUM* | `att&ck::G0096` | att&ck | [APT41](https://attack.mitre.org/groups/G0096) is a threat group that researchers have assessed as Chinese state-sponsored espionage group that also conducts financially-motivated operations. |
| APT41 | `misp::9c124874-042d-48cd-b72b-ccdc51ecbbd6` | misp | APT41 is a prolific cyber threat group that carries out Chinese state-sponsored espionage activity in addition to financially motivated activity potentially outside of state control. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1112`](https://attack.mitre.org/techniques/T1112) | Modify Registry | Persistence, Defense Impairment | *No rule* | Adversaries may interact with the Windows Registry as part of a variety of other techniques to aid in defense evasion, persistence, and execution. |
| [`T1543.003`](https://attack.mitre.org/techniques/T1543/003) | Create or Modify System Process: Windows Service | Persistence, Privilege Escalation | *No rule* | Adversaries may create or modify Windows services to repeatedly execute malicious payloads as part of persistence. |
| [`T1055`](https://attack.mitre.org/techniques/T1055) | Process Injection | Privilege Escalation, Stealth | *No rule* | Adversaries may inject code into processes in order to evade process-based defenses as well as possibly elevate privileges. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://cdn2.hubspot.net/hubfs/3354902/Cybereason%20Labs%20Analysis%20Operation%20Cobalt%20Kitty.pdf](https://cdn2.hubspot.net/hubfs/3354902/Cybereason%20Labs%20Analysis%20Operation%20Cobalt%20Kitty.pdf) |
| Public | 2 | [https://windowsreport.com/event-id-7036/](https://windowsreport.com/event-id-7036/) |
| Public | 3 | [https://superuser.com/questions/1517874/what-can-cause-a-windows-service-startup-type-to-change](https://superuser.com/questions/1517874/what-can-cause-a-windows-service-startup-type-to-change) |
| Public | 4 | [https://windowsreport.com/event-id-7045/](https://windowsreport.com/event-id-7045/) |
| Public | 5 | [https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=4697](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=4697) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `f16deda4-65b1-4825-8042-fe15524d0ce1` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2023-02-07` |
| Modified | `2024-05-23` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
