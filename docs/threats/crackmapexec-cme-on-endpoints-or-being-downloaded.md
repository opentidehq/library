[Catalogue](../README.md) / [Threat vectors](README.md)

# CrackMapExec (CME) on endpoints or being downloaded

*Threat vector · `threat::1.0` · version 2 · modified 2022-10-28 · TLP:CLEAR*

CrackMapExec is a post-compromise tool that contains a number of
modules and functionalities that allow red teams, pentesters and
threat actors to perform post-compromise actions. Detecting
both the presence of the tool itself, plus the usage of the tool
is an important baseline security detection.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Linux, Azure::Compute::Virtual Machines, Windows::Desktop |
| Actors | [Enterprise] Dragonfly, ENERGETIC BEAR, [Enterprise] APT39, APT39, [Enterprise] MuddyWater, MuddyWater, [Enterprise] FIN7, FIN7 |
| ATT&CK | [`T1003.002`](https://attack.mitre.org/techniques/T1003/002) OS Credential Dumping: Security Account Manager<br>[`T1003.003`](https://attack.mitre.org/techniques/T1003/003) OS Credential Dumping: NTDS<br>[`T1003.004`](https://attack.mitre.org/techniques/T1003/004) OS Credential Dumping: LSA Secrets<br>[`T1016`](https://attack.mitre.org/techniques/T1016) System Network Configuration Discovery<br>[`T1018`](https://attack.mitre.org/techniques/T1018) Remote System Discovery<br>[`T1049`](https://attack.mitre.org/techniques/T1049) System Network Connections Discovery<br>[`T1047`](https://attack.mitre.org/techniques/T1047) Windows Management Instrumentation<br>[`T1053.002`](https://attack.mitre.org/techniques/T1053/002) Scheduled Task/Job: At<br>[`T1059.001`](https://attack.mitre.org/techniques/T1059/001) Command and Scripting Interpreter: PowerShell<br>[`T1069.002`](https://attack.mitre.org/techniques/T1069/002) Permission Groups Discovery: Domain Groups<br>[`T1082`](https://attack.mitre.org/techniques/T1082) System Information Discovery<br>[`T1083`](https://attack.mitre.org/techniques/T1083) File and Directory Discovery<br>[`T1087.002`](https://attack.mitre.org/techniques/T1087/002) Account Discovery: Domain Account<br>[`T1110.001`](https://attack.mitre.org/techniques/T1110/001) Brute Force: Password Guessing<br>[`T1110.003`](https://attack.mitre.org/techniques/T1110/003) Brute Force: Password Spraying<br>[`T1112`](https://attack.mitre.org/techniques/T1112) Modify Registry<br>[`T1135`](https://attack.mitre.org/techniques/T1135) Network Share Discovery<br>[`T1201`](https://attack.mitre.org/techniques/T1201) Password Policy Discovery<br>[`T1550.002`](https://attack.mitre.org/techniques/T1550/002) Use Alternate Authentication Material: Pass the Hash |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** CrackMapExec is used by threat actors on compromised endpoints to for
credential access or a number of other techniques. CrackMapExec (CME)
is a swiss army knife type of tool.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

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
        kc12(["Execution"])
        kc13(["Credential Access<br>this threat"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement<br>Business disruption<br>Competitive disadvantage<br>Data Breach<br>Reputational Damages<br>Legal and regulatory<br>Monetary Loss<br>Nuisance | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Business disruption<br>Loss of competitive advantage<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Legal and regulatory costs<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Modify privileges<br>Elevation of privilege<br>Dwelling<br>Infrastructure Compromise<br>Information Disclosure<br>Modify configuration<br>Spoofing<br>Tampering | Modify privileges or permissions<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Dragonfly](https://attack.mitre.org/groups/G0035)<br>*also TEMP.Isotope, DYMALLOY, Berserk Bear, TG-4192 and 5 more* | `att&ck::G0035` | att&ck | [Dragonfly](https://attack.mitre.org/groups/G0035) is a cyber espionage group that has been attributed to Russia's Federal Security Service (FSB) Center 16. |
| ENERGETIC BEAR | `misp::64d6559c-6d5c-4585-bbf9-c17868f763ee` | misp | A Russian group that collects intelligence on the energy industry. |
| [[Enterprise] APT39](https://attack.mitre.org/groups/G0087)<br>*also ITG07, Chafer, Remix Kitten* | `att&ck::G0087` | att&ck | [APT39](https://attack.mitre.org/groups/G0087) is one of several names for cyber espionage activity conducted by the Iranian Ministry of Intelligence and Security (MOIS) through the front company Rana Intelligence Computing since at least… |
| APT39 | `misp::c2c64bd3-a325-446f-91a8-b4c0f173a30b` | misp | APT39 was created to bring together previous activities and methods used by this actor, and its activities largely align with a group publicly referred to as "Chafer." However, there are differences in what has been publicly reported due… |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1047`](https://attack.mitre.org/techniques/T1047) | Windows Management Instrumentation | Execution | *No rule* | Adversaries may abuse Windows Management Instrumentation (WMI) to execute malicious commands and payloads. |
| [`T1053.002`](https://attack.mitre.org/techniques/T1053/002) | Scheduled Task/Job: At | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the [at](https://attack.mitre.org/software/S0110) utility to perform task scheduling for initial or recurring execution of malicious code. |
| [`T1059.001`](https://attack.mitre.org/techniques/T1059/001) | Command and Scripting Interpreter: PowerShell | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may abuse PowerShell commands and scripts for execution. |
| [`T1112`](https://attack.mitre.org/techniques/T1112) | Modify Registry | Persistence, Defense Impairment | *No rule* | Adversaries may interact with the Windows Registry as part of a variety of other techniques to aid in defense evasion, persistence, and execution. |
| [`T1003.002`](https://attack.mitre.org/techniques/T1003/002) | OS Credential Dumping: Security Account Manager | Credential Access | *No rule* | Adversaries may attempt to extract credential material from the Security Account Manager (SAM) database either through in-memory techniques or through the Windows Registry where the SAM database is stored. |
| [`T1003.003`](https://attack.mitre.org/techniques/T1003/003) | OS Credential Dumping: NTDS | Credential Access | *No rule* | Adversaries may attempt to access or create a copy of the Active Directory domain database in order to steal credential information, as well as obtain other information about domain members such as devices, users, and access rights. |
| [`T1003.004`](https://attack.mitre.org/techniques/T1003/004) | OS Credential Dumping: LSA Secrets | Credential Access | *No rule* | Adversaries with SYSTEM access to a host may attempt to access Local Security Authority (LSA) secrets, which can contain a variety of different credential materials, such as credentials for service accounts. |
| [`T1110.001`](https://attack.mitre.org/techniques/T1110/001) | Brute Force: Password Guessing | Credential Access | *No rule* | Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. |
| [`T1110.003`](https://attack.mitre.org/techniques/T1110/003) | Brute Force: Password Spraying | Credential Access | *No rule* | Adversaries may use a single or small list of commonly used passwords against many different accounts to attempt to acquire valid account credentials. |
| [`T1016`](https://attack.mitre.org/techniques/T1016) | System Network Configuration Discovery | Discovery | *No rule* | Adversaries may look for details about the network configuration and settings, such as IP and/or MAC addresses, of systems they access or through information discovery of remote systems. |
| [`T1018`](https://attack.mitre.org/techniques/T1018) | Remote System Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of other systems by IP address, hostname, or other logical identifier on a network that may be used for Lateral Movement from the current system. |
| [`T1049`](https://attack.mitre.org/techniques/T1049) | System Network Connections Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of network connections to or from the compromised system they are currently accessing or from remote systems by querying for information over the network. |
| [`T1069.002`](https://attack.mitre.org/techniques/T1069/002) | Permission Groups Discovery: Domain Groups | Discovery | *No rule* | Adversaries may attempt to find domain-level groups and permission settings. |
| [`T1082`](https://attack.mitre.org/techniques/T1082) | System Information Discovery | Discovery | *No rule* | An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. |
| [`T1083`](https://attack.mitre.org/techniques/T1083) | File and Directory Discovery | Discovery | *No rule* | Adversaries may enumerate files and directories or may search in specific locations of a host or network share for certain information within a file system. |
| [`T1087.002`](https://attack.mitre.org/techniques/T1087/002) | Account Discovery: Domain Account | Discovery | *No rule* | Adversaries may attempt to get a listing of domain accounts. |
| [`T1135`](https://attack.mitre.org/techniques/T1135) | Network Share Discovery | Discovery | *No rule* | Adversaries may look for folders and drives shared on remote systems as a means of identifying sources of information to gather as a precursor for Collection and to identify potential systems of interest for Lateral Movement. |
| [`T1201`](https://attack.mitre.org/techniques/T1201) | Password Policy Discovery | Discovery | *No rule* | Adversaries may attempt to access detailed information about the password policy used within an enterprise network or cloud environment. |
| [`T1550.002`](https://attack.mitre.org/techniques/T1550/002) | Use Alternate Authentication Material: Pass the Hash | Lateral Movement | *No rule* | Adversaries may “pass the hash” using stolen password hashes to move laterally within an environment, bypassing normal system access controls. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://twitter.com/mpgn_x64/status/1584863925744521216](https://twitter.com/mpgn_x64/status/1584863925744521216) |
| Public | 2 | [https://github.com/Porchetta-Industries/CrackMapExec](https://github.com/Porchetta-Industries/CrackMapExec) |
| Public | 3 | [https://ptestmethod.readthedocs.io/en/latest/cme.html](https://ptestmethod.readthedocs.io/en/latest/cme.html) |
| Public | 4 | [https://bond-o.medium.com/crackmapexec-basics-839ef6180940](https://bond-o.medium.com/crackmapexec-basics-839ef6180940) |
| Public | 5 | [https://www.trustedsec.com/tools/crackmapexec/](https://www.trustedsec.com/tools/crackmapexec/) |
| Public | 6 | [https://github.com/maaaaz/CrackMapExecWin](https://github.com/maaaaz/CrackMapExecWin) |
| Public | 7 | [https://wiki.porchetta.industries/](https://wiki.porchetta.industries/) |
| Public | 8 | [https://attack.mitre.org/software/S0488/](https://attack.mitre.org/software/S0488/) |
| Public | 9 | [https://byt3bl33d3r.github.io/getting-the-goods-with-crackmapexec-part-1.html](https://byt3bl33d3r.github.io/getting-the-goods-with-crackmapexec-part-1.html) |
| Public | 10 | [https://wiki.porchetta.industries/news-2022/major-release-for-crackmapexec](https://wiki.porchetta.industries/news-2022/major-release-for-crackmapexec) |
| Public | 11 | [https://www.n00py.io/2017/10/detecting-crackmapexec-cme-with-bro-sysmon-and-powershell-logs/](https://www.n00py.io/2017/10/detecting-crackmapexec-cme-with-bro-sysmon-and-powershell-logs/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `79357f02-6868-4bf5-9f21-1cfd6ab03056` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-10-27` |
| Modified | `2022-10-28` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
