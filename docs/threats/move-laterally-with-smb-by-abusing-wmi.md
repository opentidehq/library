[Catalogue](../README.md) / [Threat vectors](README.md)

# Move laterally with SMB by abusing WMI

*Threat vector · `threat::1.0` · version 2 · modified 2025-01-01 · TLP:CLEAR*

Windows management instrumentation (WMI) is a tool that is implemented as service to locally
and remotely manages data, operations and configuring settings on windows operating systems.
WMI allows the administrator to see how the Operating system operates, what are its configurations
and properties and to automatically collect a systems hardware and software data. It is supporting other
scripting languages like Windows Script Host, VBScript, and PowerShell. WMI can be interacted
locally and remotely. WMI is a powerful tool which allows the threat actor to install backdoor, 
code execution as well as do lateral movement.
As the threat actor has the valid credentials (password or hashes) they can specify malicious events to
happen for example every time the victim restarts the computer run the executable that is present
in the specified directory.

Payload loaded may allow the threat actor to make a separate call to the Remote Procedure Call (RPC) 
on the victim machine, which is running over the SMB protocol.
The named pipe is then used to move laterally with the protocol.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Highly significant incident |
| Kill chain | Lateral Movement |
| Surface | Windows, Remote Access, Windows::Desktop, Azure::Compute::Virtual Machines |
| Actors | [Enterprise] APT32, APT32, [Enterprise] APT29, UNC2452, [Enterprise] Blue Mockingbird, [Enterprise] Chimera, [Enterprise] Cobalt Group, Cobalt, [Enterprise] FIN6, FIN6, [Enterprise] FIN7, FIN7, [Enterprise] GALLIUM, GALLIUM, [Enterprise] Gamaredon Group, Gamaredon Group, [Enterprise] APT38, Lazarus Group, [Enterprise] Leviathan, APT40, [Enterprise] Magic Hound, TA453, [Enterprise] menuPass, APT10, [Enterprise] MuddyWater, MuddyWater, [Enterprise] Mustang Panda, RedDelta, [Enterprise] APT30, APT30, [Enterprise] OilRig, OilRig, [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] Wizard Spider, UNC1878 |
| ATT&CK | [`T1570`](https://attack.mitre.org/techniques/T1570) Lateral Tool Transfer<br>[`T1047`](https://attack.mitre.org/techniques/T1047) Windows Management Instrumentation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** It is a built-in tool developped by Microsoft and belonging to Sysinternal command-line tools. It should be installed
However SMB is a native protocol that do not require any installation.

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
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"])
        kc11(["Privilege Escalation<br>Admin SMB shares privilege<br>escalation exploit"])
        kc12(["Execution"])
        kc13(["Credential Access<br>Lateral movement using<br>Impacket framework"])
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
    class kc10,kc11,kc13 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Identity Theft<br>Asset and fraud | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Asset and fraud-related losses |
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
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Blue Mockingbird](https://attack.mitre.org/groups/G0108) | `att&ck::G0108` | att&ck | [Blue Mockingbird](https://attack.mitre.org/groups/G0108) is a cluster of observed activity involving Monero cryptocurrency-mining payloads in dynamic-link library (DLL) form on Windows systems. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] Cobalt Group](https://attack.mitre.org/groups/G0080)<br>*also GOLD KINGSWOOD, Cobalt Gang, Cobalt Spider* | `att&ck::G0080` | att&ck | [Cobalt Group](https://attack.mitre.org/groups/G0080) is a financially motivated threat group that has primarily targeted financial institutions since at least 2016. |
| Cobalt | `misp::01967480-c49b-4d4a-a7fa-aef0eaf535fe` | misp | A criminal group dubbed Cobalt is behind synchronized ATM heists that saw machines across Europe, CIS countries (including Russia), and Malaysia being raided simultaneously, in the span of a few hours. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] GALLIUM](https://attack.mitre.org/groups/G0093)<br>*also Granite Typhoon* | `att&ck::G0093` | att&ck | [GALLIUM](https://attack.mitre.org/groups/G0093) is a cyberespionage group that has been active since at least 2012, primarily targeting telecommunications companies, financial institutions, and government entities in Afghanistan… |
| GALLIUM | `misp::e400b6c5-77cf-453d-ba0f-44575583ac6c` | misp | GALLIUM, is a threat actor believed to be targeting telecommunication providers over the world, mostly South-East Asia, Europe and Africa. |
| [[Enterprise] Gamaredon Group](https://attack.mitre.org/groups/G0047)<br>*also IRON TILDEN, Primitive Bear, ACTINIUM, Armageddon and 4 more* | `att&ck::G0047` | att&ck | [Gamaredon Group](https://attack.mitre.org/groups/G0047) is a suspected Russian cyber espionage group that has targeted military, law enforcement, judiciary, non-profit, and non-governmental organizations in Ukraine since at least 2013. |
| Gamaredon Group | `misp::1a77e156-76bc-43f5-bdd7-bd67f30fbbbb` | misp | Unit 42 threat researchers have recently observed a threat group distributing new, custom developed malware. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] Leviathan](https://attack.mitre.org/groups/G0065)<br>*also MUDCARP, Kryptonite Panda, Gadolinium, BRONZE MOHAWK and 4 more* | `att&ck::G0065` | att&ck | [Leviathan](https://attack.mitre.org/groups/G0065) is a Chinese state-sponsored cyber espionage group that has been attributed to the Ministry of State Security's (MSS) Hainan State Security Department and an affiliated front company. |
| APT40 | `misp::5b4b6980-3bc7-11e8-84d6-879aaac37dd9` | misp | Leviathan is an espionage actor targeting organizations and high-value targets in defense and government. |
| [[Enterprise] Magic Hound](https://attack.mitre.org/groups/G0059)<br>*also TA453, COBALT ILLUSION, Charming Kitten, ITG18 and 4 more* | `att&ck::G0059` | att&ck | [Magic Hound](https://attack.mitre.org/groups/G0059) is an Iranian-sponsored threat group that conducts long term, resource-intensive cyber espionage operations, likely on behalf of the Islamic Revolutionary Guard Corps. |
| TA453 | `misp::c1d44f44-425e-48fd-b78b-84b988da8bc3` | misp | TA453 has employed the use of compromised accounts, malware, and confrontational lures to go after targets with a range of backgrounds from medical researchers to realtors to travel agencies. |
| [[Enterprise] menuPass](https://attack.mitre.org/groups/G0045)<br>*also Cicada, POTASSIUM, Stone Panda, APT10 and 4 more* | `att&ck::G0045` | att&ck | [menuPass](https://attack.mitre.org/groups/G0045) is a threat group that has been active since at least 2006. |
| APT10 | `misp::56b37b05-72e7-4a89-ba8a-61ce45269a8c` | misp | menuPass is a threat group that has been active since at least 2006. |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] Mustang Panda](https://attack.mitre.org/groups/G0129)<br>*also TA416, RedDelta, BRONZE PRESIDENT, STATELY TAURUS and 11 more* | `att&ck::G0129` | att&ck | [Mustang Panda](https://attack.mitre.org/groups/G0129) is a China-based cyber espionage threat actor that has been conducting operations since at least 2012. |
| RedDelta | `misp::fceed509-938e-4f9e-acd4-76e6c28dc6f1` | misp | Likely Chinese state-sponsored threat activity group RedDelta targeting organizations within Europe and Southeast Asia using a customized variant of the PlugX backdoor. |
| [[Enterprise] APT30](https://attack.mitre.org/groups/G0013) | `att&ck::G0013` | att&ck | [APT30](https://attack.mitre.org/groups/G0013) is a threat group suspected to be associated with the Chinese government. |
| APT30 | `misp::d3881afe-f781-4c53-9f68-33487a119a59` | misp | APT30 is a threat group suspected to be associated with the Chinese government. |
| [[Enterprise] OilRig](https://attack.mitre.org/groups/G0049)<br>*also COBALT GYPSY, IRN2, APT34, Helix Kitten and 7 more* | `att&ck::G0049` | att&ck | [OilRig](https://attack.mitre.org/groups/G0049) is a suspected Iranian threat group that has targeted Middle Eastern and international victims since at least 2014. |
| OilRig | `misp::42be2a84-5a5c-4c6d-9864-3f09d75bb0ba` | misp | OilRig is an Iranian threat group operating primarily in the Middle East by targeting organizations in this region that are in a variety of different industries; however, this group has occasionally targeted organizations outside of the… |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1047`](https://attack.mitre.org/techniques/T1047) | Windows Management Instrumentation | Execution | *No rule* | Adversaries may abuse Windows Management Instrumentation (WMI) to execute malicious commands and payloads. |
| [`T1570`](https://attack.mitre.org/techniques/T1570) | Lateral Tool Transfer | Lateral Movement | *No rule* | Adversaries may transfer tools or other files between systems in a compromised environment. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Move laterally with SMB by abusing WMI
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Discovery"]
        thr4{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr2{{"Admin SMB shares privilege<br>escalation exploit"}}
    end
    subgraph lane3["Credential Access"]
        thr3{{"Lateral movement using<br>Impacket framework"}}
    end
    subgraph lane4["Lateral Movement"]
        thr1{{"Move laterally with SMB by<br>abusing WMI"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 ==>|"implemented"| thr2
    thr4 -->|"precedes"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://attack.mitre.org/techniques/T1047/](https://attack.mitre.org/techniques/T1047/) |
| Public | 2 | [https://essay.utwente.nl/71415/1/Ullah_MA_EWI.pdf](https://essay.utwente.nl/71415/1/Ullah_MA_EWI.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `f33a693b-04cd-476e-9067-9deab561e55a` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-08-17` |
| Modified | `2025-01-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
