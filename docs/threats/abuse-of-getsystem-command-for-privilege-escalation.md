[Catalogue](../README.md) / [Threat vectors](README.md)

# Abuse of Getsystem command for privilege escalation

*Threat vector · `threat::1.0` · version 2 · modified 2025-02-04 · TLP:CLEAR*

Use of Getsystem command to elevate from a local administrator to the SYSTEM user.
There are different tools to do this, most popular are Cobalt Strike beacons and 
Metasploit Meterpreter payload.

Both tools first attempt to use “named pipe impersonation” to achieve SYSTEM privileges.
This involves creating a Windows Service to execute as NT AUTHORITY\SYSTEM and feeding
data to it through a named pipe that is randomly created by the malicious payload.

The getsystem command has three techniques. The first two rely on named pipe impersonation.
The last one relies on token duplication.

## Technique 1.

It creates a named pipe from Meterpreter. It also creates and runs a service that runs
cmd.exe /c echo “some data” >\\.\pipe\[random pipe here]. When the spawned cmd.exe connects
to Meterpreter’s named pipe, Meterpreter has the opportunity to impersonate that security 
context. Impersonation of clients is a named pipes feature. 
The context of the service is SYSTEM, so when you impersonate it, you become SYSTEM.

## Technique 2.

It is like technique 1. It creates a named pipe and impersonates the security context of
the first client to connect to it. To create a client with the SYSTEM user context,
this technique drops a DLL to disk(and schedules rundll32.exe as a service to run the
DLL as SYSTEM. The DLL connects to the named pipe.

## Technique 3.

It is a little different. This technique assumes you have SeDebugPrivileges—something getprivs
can help with. It loops through all open services to find one that is running as SYSTEM and
that you have permissions to inject into. It uses reflective DLL injection to run its elevator.dll
in the memory space of the service it finds. This technique also passes the current thread id 
(from Meterpreter) to elevator.dll. When run, elevator.dll gets the SYSTEM token, opens the primary 
thread in Meterpreter, and tries to apply the SYSTEM token to it.

This technique’s implementation limits itself to x86 environments only. On the bright side, 
it does not require spawning a new process and it takes place entirely in memory.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Active Directory, Windows, Windows::Desktop |
| Actors | [Enterprise] Aquatic Panda, [Enterprise] Cobalt Group, [Enterprise] Cinnamon Tempest, [Enterprise] LuminousMoth, MUSTANG PANDA, APT32, ToddyCat, APT19, TA505, CopyKittens, DarkHydrus, Mustard Tempest, APT41, APT10, FIN7, Sandworm, APT40, APT29, APT37, WIZARD SPIDER, INDRIK SPIDER |
| ATT&CK | [`T1134.002`](https://attack.mitre.org/techniques/T1134/002) Access Token Manipulation: Create Process with Token |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have administrative privileges on Windows systems within 
the enterprise network.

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
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>this threat"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Business disruption<br>Reputational Damages<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Increased operating costs |
| Leverage | Modify configuration<br>Modify data<br>Tampering<br>New Accounts | Modify configuration or services<br>Modify stored data or content<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Ability to create new arbitrary user accounts. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Aquatic Panda](https://attack.mitre.org/groups/G0143) | `att&ck::G0143` | att&ck | [Aquatic Panda](https://attack.mitre.org/groups/G0143) is a suspected China-based threat group with a dual mission of intelligence collection and industrial espionage. |
| [[Enterprise] Cobalt Group](https://attack.mitre.org/groups/G0080)<br>*also GOLD KINGSWOOD, Cobalt Gang, Cobalt Spider* | `att&ck::G0080` | att&ck | [Cobalt Group](https://attack.mitre.org/groups/G0080) is a financially motivated threat group that has primarily targeted financial institutions since at least 2016. |
| [[Enterprise] Cinnamon Tempest](https://attack.mitre.org/groups/G1021)<br>*also DEV-0401, Emperor Dragonfly, BRONZE STARLIGHT* | `att&ck::G1021` | att&ck | [Cinnamon Tempest](https://attack.mitre.org/groups/G1021) is a China-based threat group that has been active since at least 2021 deploying multiple strains of ransomware based on the leaked [Babuk](https://attack.mitre.org/software/S0638)… |
| [[Enterprise] LuminousMoth](https://attack.mitre.org/groups/G1014) | `att&ck::G1014` | att&ck | [LuminousMoth](https://attack.mitre.org/groups/G1014) is a Chinese-speaking cyber espionage group that has been active since at least October 2020. |
| MUSTANG PANDA | `misp::78bf726c-a9e6-11e8-9e43-77249a2f7339` | misp | This threat actor targets nongovernmental organizations using Mongolian-themed lures for espionage purposes. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| ToddyCat | `misp::091a0b69-74de-44b6-bb12-16b7a8fd078b` | misp | ToddyCat is responsible for multiple sets of attacks detected since December 2020 against high-profile entities in Europe and Asia. |
| APT19 | `misp::066d25c1-71bd-4bd4-8ca7-edbba00063f4` | misp | Adversary group targeting financial, technology, non-profit organisations. |
| TA505 | `misp::03c80674-35f8-4fe0-be2b-226ed0fcd69f` | misp | TA505, the name given by Proofpoint, has been in the cybercrime business for at least four years. |
| CopyKittens | `misp::8cca9a1d-66e4-4bc4-ad49-95f759f4c1ae` | misp | - |
| DarkHydrus | `misp::ce2c2dfd-2445-4fbc-a747-9e7092e383f9` | misp | In July 2018, Unit 42 analyzed a targeted attack using a novel file type against at least one government agency in the Middle East. |
| Mustard Tempest | `misp::3ce9610b-2435-4c41-80d1-3f95a5ff2984` | misp | Mustard Tempest is a threat actor that primarily uses malvertising as their main technique to gain access to and profile networks. |
| APT41 | `misp::9c124874-042d-48cd-b72b-ccdc51ecbbd6` | misp | APT41 is a prolific cyber threat group that carries out Chinese state-sponsored espionage activity in addition to financially motivated activity potentially outside of state control. |
| APT10 | `misp::56b37b05-72e7-4a89-ba8a-61ce45269a8c` | misp | menuPass is a threat group that has been active since at least 2006. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| Sandworm | `misp::f512de42-f76b-40d2-9923-59e7dbdfec35` | misp | This threat actor targets industrial control systems, using a tool called Black Energy, associated with electricity and power generation for espionage, denial of service, and data destruction purposes. |
| APT40 | `misp::5b4b6980-3bc7-11e8-84d6-879aaac37dd9` | misp | Leviathan is an espionage actor targeting organizations and high-value targets in defense and government. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| APT37 | `misp::50cd027f-df14-40b2-aa22-bf5de5061163` | misp | APT37 has likely been active since at least 2012 and focuses on targeting the public and private sectors primarily in South Korea. |
| WIZARD SPIDER | `misp::bdf4fe4f-af8a-495f-a719-cf175cecda1f` | misp | Wizard Spider is reportedly associated with Grim Spider and Lunar Spider. |
| INDRIK SPIDER | `misp::658314bc-3bb8-48d2-913a-c528607b75c8` | misp | INDRIK SPIDER is a sophisticated eCrime group that has been operating Dridex since June 2014. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1134.002`](https://attack.mitre.org/techniques/T1134/002) | Access Token Manipulation: Create Process with Token | Privilege Escalation, Stealth | *No rule* | Adversaries may create a new process with an existing token to escalate privileges and bypass access controls. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://github.com/S1ckB0y1337/Cobalt-Strike-CheatSheet](https://github.com/S1ckB0y1337/Cobalt-Strike-CheatSheet) |
| Public | 2 | [https://redcanary.com/threat-detection-report/threats/cobalt-strike/](https://redcanary.com/threat-detection-report/threats/cobalt-strike/) |
| Public | 3 | [https://www.offsec.com/metasploit-unleashed/privilege-escalation/](https://www.offsec.com/metasploit-unleashed/privilege-escalation/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `49625e57-94e0-4185-8466-ac68fe15b7e1` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-02-03` |
| Modified | `2025-02-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
