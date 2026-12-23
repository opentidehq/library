[Catalogue](../README.md) / [Threat vectors](README.md)

# Pass the hash using impersonation within an existing process

*Threat vector · `threat::1.0` · version 2 · modified 2024-05-15 · TLP:CLEAR*

Adversaries may use a particular flavor of pass the hash - to leverage 
an acquired handle (hash) on NT AUTHORITY\SYSTEM access token to spawn a 
new NT AUTHORITY\SYSTEM context process, impersonate the token for this
process into the attacker-desired existing thread, and then kill the 
spawned NT AUTHORITY\SYSTEM process again, making it a temp process used
to allow the threat actor to elevate privileges to NT AUTHORITY\SYSTEM.

This sets the technique apart from spawning a new process with the 
attacker-desired privileges that pass the hash without use of the 
/IMPERSONATE option leads to. 

Elevating privileges on Windows to System allows a threat actor (or 
sysadmin) to do things that are not possible without SYSTEM/root 
privileges.

Pass the hash is a method of authenticating as a user without having 
access to the user's cleartext password by stealing password hashes. This 
method bypasses standard authentication steps that require a cleartext 
password, moving directly into the portion of the authentication that uses 
the password hash. 

Mimikatz sekurlsa module with the /impersonate option implements this
particular approach as an option alongside other more known NTLM based
procedures.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Windows, OAuth / OIDC, Remote Access, Windows::Desktop, Web Servers, Kerberos |
| Actors | [Enterprise] APT28, APT28, [Enterprise] APT1, APT1, [Enterprise] APT32, APT32, [Enterprise] Chimera, [Enterprise] GALLIUM, GALLIUM, [Enterprise] Kimsuky, TA406 |
| ATT&CK | [`T1550.002`](https://attack.mitre.org/techniques/T1550/002) Use Alternate Authentication Material: Pass the Hash |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires an already compromised endpoint.

Doing pass-the-hash on a Windows system requires specific privilege. 
It either requires elevated privileges (by previously running 
privilege:debug or by executing Mimikatz as the NT-AUTHORITY\SYSTEM 
account). This doesn't apply to pass-the-ticket which uses an official API.

Pth works on windows computers of every kind, however later versions 
natively have some level of defenses/mitigations built in.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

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
        kc11(["Privilege Escalation<br>this threat"])
        kc12(["Execution<br>Using a Windows command<br>prompt for credential<br>manipulation +2"])
        kc13(["Credential Access<br>Credential manipulation on<br>local Windows endpoint +2"])
        kc14(["Lateral Movement<br>Pass-the-hash on SMB<br>network shares"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5,kc7,kc12,kc13,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Identity Theft<br>Impairement<br>Data Breach | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Elevation of privilege<br>Information Disclosure<br>Spoofing<br>Tampering<br>Repudiation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations. |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Kerberos | Kerberos network authentication protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT1](https://attack.mitre.org/groups/G0006)<br>*also Comment Crew, Comment Group, Comment Panda* | `att&ck::G0006` | att&ck | [APT1](https://attack.mitre.org/groups/G0006) is a Chinese threat group that has been attributed to the 2nd Bureau of the People’s Liberation Army (PLA) General Staff Department’s (GSD) 3rd Department, commonly known by its Military Unit… |
| APT1 | `misp::1cb7e1cc-d695-42b1-92f4-fd0112a3c9be` | misp | PLA Unit 61398 (Chinese: 61398部队, Pinyin: 61398 bùduì) is the Military Unit Cover Designator (MUCD)[1] of a People's Liberation Army advanced persistent threat unit that has been alleged to be a source of Chinese computer hacking attacks |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] GALLIUM](https://attack.mitre.org/groups/G0093)<br>*also Granite Typhoon* | `att&ck::G0093` | att&ck | [GALLIUM](https://attack.mitre.org/groups/G0093) is a cyberespionage group that has been active since at least 2012, primarily targeting telecommunications companies, financial institutions, and government entities in Afghanistan… |
| GALLIUM | `misp::e400b6c5-77cf-453d-ba0f-44575583ac6c` | misp | GALLIUM, is a threat actor believed to be targeting telecommunication providers over the world, mostly South-East Asia, Europe and Africa. |
| [[Enterprise] Kimsuky](https://attack.mitre.org/groups/G0094)<br>*also Black Banshee, Velvet Chollima, Emerald Sleet, THALLIUM and 5 more* | `att&ck::G0094` | att&ck | [Kimsuky](https://attack.mitre.org/groups/G0094) is a Democratic People's Republic of Korea (DPRK)-based cyber espionage group that has been active since at least 2012. |
| TA406 | `misp::89f005f9-22e9-4c50-9b48-e94c521266e5` | misp | TA406 is engaging in malware distribution, phishing, intelligence collection, and cryptocurrency theft, resulting in a wide range of criminal activities. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1550.002`](https://attack.mitre.org/techniques/T1550/002) | Use Alternate Authentication Material: Pass the Hash | Lateral Movement | *No rule* | Adversaries may “pass the hash” using stolen password hashes to move laterally within an environment, bypassing normal system access controls. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Pass the hash using impersonation within an existing process
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr11{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr4{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Privilege Escalation"]
        thr1{{"Pass the hash using<br>impersonation within an<br>existing process"}}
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
        thr3{{"Pass-the-hash on SMB<br>network shares"}}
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
    thr11 -->|"precedes"| thr3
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

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://attack.mitre.org/techniques/T1550/002/](https://attack.mitre.org/techniques/T1550/002/) |
| Public | 2 | [https://adsecurity.org/?page_id=1821](https://adsecurity.org/?page_id=1821) |
| Public | 3 | [https://adsecurity.org/?p=2362](https://adsecurity.org/?p=2362) |
| Public | 4 | [https://www.sentinelone.com/cybersecurity-101/mimikatz/](https://www.sentinelone.com/cybersecurity-101/mimikatz/) |
| Public | 5 | [https://tools.thehacker.recipes/mimikatz/modules/sekurlsa/pth](https://tools.thehacker.recipes/mimikatz/modules/sekurlsa/pth) |
| Public | 6 | [https://www.fireeye.com/content/dam/fireeye-www/services/pdfs/mandiant-apt1-report.pdf](https://www.fireeye.com/content/dam/fireeye-www/services/pdfs/mandiant-apt1-report.pdf) |
| Public | 7 | [https://tools.thehacker.recipes/mimikatz/modules/sekurlsa](https://tools.thehacker.recipes/mimikatz/modules/sekurlsa) |
| Public | 8 | [https://attack.mitre.org/software/S0154/](https://attack.mitre.org/software/S0154/) |
| Public | 9 | [https://www.tevora.com/threat-blog/about-windows-process-thread-tokens-and-pass-the-hash/](https://www.tevora.com/threat-blog/about-windows-process-thread-tokens-and-pass-the-hash/) |
| Public | 10 | [https://github.com/gentilkiwi/mimikatz/blob/master/mimikatz/modules/sekurlsa/kuhl_m_sekurlsa.c#L975-L987](https://github.com/gentilkiwi/mimikatz/blob/master/mimikatz/modules/sekurlsa/kuhl_m_sekurlsa.c#L975-L987) |
| Public | 11 | [https://twitter.com/gentilkiwi/status/1592805645824425984?s=20&t=VyUJnGjfUYV4J21s-rS8ew](https://twitter.com/gentilkiwi/status/1592805645824425984?s=20&t=VyUJnGjfUYV4J21s-rS8ew) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `479a8b31-5f7e-4fd6-94ca-a5556315e1b8` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-11-15` |
| Modified | `2024-05-15` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
