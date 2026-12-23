[Catalogue](../README.md) / [Threat vectors](README.md)

# Pass-the-hash on SMB network shares

*Threat vector · `threat::1.0` · version 2 · modified 2025-10-01 · TLP:CLEAR*

In a **Pass-the-Hash attack (PtH)**, Attackers may use offensive tools to load 
the NTLM hash and try to connect to SMB network shares that are reachable 
from the attacker device (SMB port is open to the internet - initial access) 
or from a compromised station under attacker's control - lateral movement. 

Crackmapexec is an excellent tool to try to connect to SMB network 
shares using NTLM hash (PtH).  

It scales really well as you can simply point and shoot at a whole 
subnet or list of IP addresses.  

Attacker may obtain read-only access to SMB network shares and could retrieve 
additional information.  

They may get write access to the share and then be able to drop files 
that victims might be enticed to open or to execute.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Highly significant incident |
| Kill chain | Lateral Movement |
| Surface | Windows, Remote Access, Windows::Desktop, Azure::Compute::Virtual Machines |
| Actors | [Enterprise] APT28, APT28, [Enterprise] APT1, APT1, [Enterprise] APT39, APT39, [Enterprise] APT32, APT32, [Enterprise] APT33, APT33, [Enterprise] Aquatic Panda, Tonto Team, [Enterprise] Blue Mockingbird, [Enterprise] BRONZE BUTLER, Tick, [Enterprise] Cobalt Group, Cobalt, [Enterprise] FIN6, FIN6, [Enterprise] Fox Kitten, Fox Kitten, [Enterprise] HAFNIUM, HAFNIUM |
| ATT&CK | [`T1003.001`](https://attack.mitre.org/techniques/T1003/001) OS Credential Dumping: LSASS Memory<br>[`T1550.002`](https://attack.mitre.org/techniques/T1550/002) Use Alternate Authentication Material: Pass the Hash<br>[`T1021.002`](https://attack.mitre.org/techniques/T1021/002) Remote Services: SMB/Windows Admin Shares |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attacker needs to have captured a valid NTLM hash,
Kerberos is disabled or NTML authentication is accepted as alternate method,
SMB ports needs to be open  from attacker perspective

**Kill chain** (phase 14 of 18, stage Network Propagation): … Execution → Credential Access → **Lateral Movement** → Collection → Exfiltration …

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
        kc5(["Exploitation<br>NTLM credentials dumping<br>via SMB connection"])
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Pass the hash using<br>impersonation within an<br>existing process +1"])
        kc12(["Execution<br>Using a Windows command<br>prompt for credential<br>manipulation +2"])
        kc13(["Credential Access<br>Credential manipulation on<br>local Windows endpoint +2"])
        kc14(["Lateral Movement<br>this threat"])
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
    class kc14 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc14 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5,kc7,kc11,kc12,kc13 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Data Breach<br>Impairement | Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Alter behavior<br>Elevation of privilege<br>Spoofing | Influence or alter human behavior<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Lateral Movement | Techniques that enable an adversary to horizontally access and control other remote systems. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT1](https://attack.mitre.org/groups/G0006)<br>*also Comment Crew, Comment Group, Comment Panda* | `att&ck::G0006` | att&ck | [APT1](https://attack.mitre.org/groups/G0006) is a Chinese threat group that has been attributed to the 2nd Bureau of the People’s Liberation Army (PLA) General Staff Department’s (GSD) 3rd Department, commonly known by its Military Unit… |
| APT1 | `misp::1cb7e1cc-d695-42b1-92f4-fd0112a3c9be` | misp | PLA Unit 61398 (Chinese: 61398部队, Pinyin: 61398 bùduì) is the Military Unit Cover Designator (MUCD)[1] of a People's Liberation Army advanced persistent threat unit that has been alleged to be a source of Chinese computer hacking attacks |
| [[Enterprise] APT39](https://attack.mitre.org/groups/G0087)<br>*also ITG07, Chafer, Remix Kitten* | `att&ck::G0087` | att&ck | [APT39](https://attack.mitre.org/groups/G0087) is one of several names for cyber espionage activity conducted by the Iranian Ministry of Intelligence and Security (MOIS) through the front company Rana Intelligence Computing since at least… |
| APT39 | `misp::c2c64bd3-a325-446f-91a8-b4c0f173a30b` | misp | APT39 was created to bring together previous activities and methods used by this actor, and its activities largely align with a group publicly referred to as "Chafer." However, there are differences in what has been publicly reported due… |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] APT33](https://attack.mitre.org/groups/G0064)<br>*also HOLMIUM, Elfin, Peach Sandstorm* | `att&ck::G0064` | att&ck | [APT33](https://attack.mitre.org/groups/G0064) is a suspected Iranian threat group that has carried out operations since at least 2013. |
| APT33 | `misp::4f69ec6d-cb6b-42af-b8e2-920a2aa4be10` | misp | Our analysis reveals that APT33 is a capable group that has carried out cyber espionage operations since at least 2013. |
| [[Enterprise] Aquatic Panda](https://attack.mitre.org/groups/G0143) | `att&ck::G0143` | att&ck | [Aquatic Panda](https://attack.mitre.org/groups/G0143) is a suspected China-based threat group with a dual mission of intelligence collection and industrial espionage. |
| Tonto Team | `misp::0ab7c8de-fc23-4793-99aa-7ee336199e26` | misp | Tonto Team is a Chinese-speaking APT group that has been active since at least 2013. |
| [[Enterprise] Blue Mockingbird](https://attack.mitre.org/groups/G0108) | `att&ck::G0108` | att&ck | [Blue Mockingbird](https://attack.mitre.org/groups/G0108) is a cluster of observed activity involving Monero cryptocurrency-mining payloads in dynamic-link library (DLL) form on Windows systems. |
| [[Enterprise] BRONZE BUTLER](https://attack.mitre.org/groups/G0060)<br>*also REDBALDKNIGHT, Tick* | `att&ck::G0060` | att&ck | [BRONZE BUTLER](https://attack.mitre.org/groups/G0060) is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |
| Tick | `misp::add6554a-815a-4ac3-9b22-9337b9661ab8` | misp | Tick is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |
| [[Enterprise] Cobalt Group](https://attack.mitre.org/groups/G0080)<br>*also GOLD KINGSWOOD, Cobalt Gang, Cobalt Spider* | `att&ck::G0080` | att&ck | [Cobalt Group](https://attack.mitre.org/groups/G0080) is a financially motivated threat group that has primarily targeted financial institutions since at least 2016. |
| Cobalt | `misp::01967480-c49b-4d4a-a7fa-aef0eaf535fe` | misp | A criminal group dubbed Cobalt is behind synchronized ATM heists that saw machines across Europe, CIS countries (including Russia), and Malaysia being raided simultaneously, in the span of a few hours. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] Fox Kitten](https://attack.mitre.org/groups/G0117)<br>*also UNC757, Parisite, Pioneer Kitten, RUBIDIUM and 1 more* | `att&ck::G0117` | att&ck | [Fox Kitten](https://attack.mitre.org/groups/G0117) is threat actor with a suspected nexus to the Iranian government that has been active since at least 2017 against entities in the Middle East, North Africa, Europe, Australia, and North… |
| Fox Kitten | `misp::bfb0bc20-5bdf-47ff-b07f-dbd9a3cb9772` | misp | PIONEER KITTEN is an Iran-based adversary that has been active since at least 2017 and has a suspected nexus to the Iranian government. |
| [[Enterprise] HAFNIUM](https://attack.mitre.org/groups/G0125)<br>*also Operation Exchange Marauder, Silk Typhoon* | `att&ck::G0125` | att&ck | [HAFNIUM](https://attack.mitre.org/groups/G0125) is a likely state-sponsored cyber espionage group operating out of China that has been active since at least January 2021. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1003.001`](https://attack.mitre.org/techniques/T1003/001) | OS Credential Dumping: LSASS Memory | Credential Access | *No rule* | Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS). |
| [`T1021.002`](https://attack.mitre.org/techniques/T1021/002) | Remote Services: SMB/Windows Admin Shares | Lateral Movement | *No rule* | Adversaries may use [Valid Accounts](https://attack.mitre.org/techniques/T1078) to interact with a remote network share using Server Message Block (SMB). |
| [`T1550.002`](https://attack.mitre.org/techniques/T1550/002) | Use Alternate Authentication Material: Pass the Hash | Lateral Movement | *No rule* | Adversaries may “pass the hash” using stolen password hashes to move laterally within an environment, bypassing normal system access controls. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Pass-the-hash on SMB network shares
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr11{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr3{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Privilege Escalation"]
        thr4{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr5{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane4["Execution"]
        thr7{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr8{{"PowerShell usage for<br>credential manipulation"}}
        thr9{{"Script execution on<br>Windows for credential<br>manipulation"}}
    end
    subgraph lane5["Credential Access"]
        thr2{{"Credential manipulation on<br>local Windows endpoint"}}
        thr6{{"Mimikatz execution on<br>compromised endpoint"}}
        thr10{{"Manipulation of<br>credentials stored in<br>LSASS"}}
    end
    subgraph lane6["Lateral Movement"]
        thr1{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr6 ==>|"implemented"| thr2
    thr7 ==>|"implemented"| thr2
    thr8 ==>|"implemented"| thr2
    thr9 ==>|"implemented"| thr2
    thr2 -->|"precedes"| thr10
    thr11 -->|"precedes"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [NTLM credentials dumping via SMB connection](ntlm-credentials-dumping-via-smb-connection.md) | sequence | Attackers needs to have successfully captured a valid NTLM hash |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://essay.utwente.nl/71415/1/Ullah_MA_EWI.pdf](https://essay.utwente.nl/71415/1/Ullah_MA_EWI.pdf) |
| Public | 2 | [https://www.stationx.net/pass-the-hash-attack/](https://www.stationx.net/pass-the-hash-attack/) |
| Public | 3 | [https://viperone.gitbook.io/pentest-everything/everything/everything-active-directory/lateral-movement/alternate-authentication-material/wip-pass-the-hash](https://viperone.gitbook.io/pentest-everything/everything/everything-active-directory/lateral-movement/alternate-authentication-material/wip-pass-the-hash) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `5ea50181-1124-49aa-9d2c-c74103e86fd5` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-08-30` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
