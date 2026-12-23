[Catalogue](../README.md) / [Threat vectors](README.md)

# Listing passwords stored in registry

*Threat vector · `threat::1.0` · version 1 · modified 2024-11-27 · TLP:CLEAR*

Listing passwords stored in the Windows Registry is a technique employed by adversaries 
to extract sensitive credentials from compromised systems. The Windows Registry is a 
centralized database that stores configuration settings and options for the operating 
system and installed applications. Some applications, due to misconfigurations or poor 
security practices, store user credentials in the registry, sometimes in plaintext 
or in an easily reversible format.  

Threat actors may use the built-in Windows command-line utility reg.exe to query registry 
keys that potentially contain stored credentials.  

```bat
reg query HKLM /f password /t REG_SZ /s
```
This command is scanning registry hives for the value password.  

PowerShell provides a powerful scripting environment that can recursively search the 
registry for keys containing specific terms like "password."  

```powershell
Get-ChildItem -Path Registry:: -Recurse -ErrorAction SilentlyContinue |
Get-ItemProperty |
Where-Object { $_.PSObject.Properties.Name -match "Password" -and $_.Password }
```
This script searches all registry keys for properties named "Password" and lists them if found.  

Some applications store credentials in specific registry locations. For example, 
VPN clients or database tools might store user credentials under their software keys in HKCU or HKLM hives.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Collection |
| Surface | Windows, Active Directory, Windows::Desktop, Azure::Compute::Virtual Machines |
| Actors | [Enterprise] APT32, APT32, [Enterprise] APT28, APT28, [Enterprise] APT29, UNC2452, [Enterprise] Wizard Spider, UNC1878, [Enterprise] Turla, Turla |
| ATT&CK | [`T1552.002`](https://attack.mitre.org/techniques/T1552/002) Unsecured Credentials: Credentials in Registry |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have access to a Windows system where applications store credentials 
in the registry and possess sufficient privileges to read registry keys 
containing those credentials.

**Kill chain** (phase 15 of 18, stage Action on Objectives): … Credential Access → Lateral Movement → **Collection** → Exfiltration → Impact …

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
        kc13(["Credential Access"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>this threat"])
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
    class kc15 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc15 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption |
| Leverage | Information Disclosure<br>Dwelling<br>Spoofing | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] Turla](https://attack.mitre.org/groups/G0010)<br>*also IRON HUNTER, Group 88, Waterbug, WhiteBear and 5 more* | `att&ck::G0010` | att&ck | [Turla](https://attack.mitre.org/groups/G0010) is a cyber espionage threat group that has been attributed to Russia's Federal Security Service (FSB). |
| Turla | `misp::fa80877c-f509-4daf-8b62-20aba1635f68` | misp | A 2014 Guardian article described Turla as: 'Dubbed the Turla hackers, initial intelligence had indicated western powers were key targets, but it was later determined embassies for Eastern Bloc nations were of more interest. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1552.002`](https://attack.mitre.org/techniques/T1552/002) | Unsecured Credentials: Credentials in Registry | Credential Access | *No rule* | Adversaries may search the Registry on compromised systems for insecurely stored credentials. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ired.team/offensive-security/credential-access-and-credential-dumping/t1214-credentials-in-registry](https://www.ired.team/offensive-security/credential-access-and-credential-dumping/t1214-credentials-in-registry) |
| Public | 2 | [https://research.splunk.com/endpoint/a8b3124e-2278-4b73-ae9c-585117079fb2/](https://research.splunk.com/endpoint/a8b3124e-2278-4b73-ae9c-585117079fb2/) |
| Public | 3 | [https://dmcxblue.gitbook.io/red-team-notes-2-0/red-team-techniques/credential-access/t1552-unsecured-credentials/credentials-in-registry](https://dmcxblue.gitbook.io/red-team-notes-2-0/red-team-techniques/credential-access/t1552-unsecured-credentials/credentials-in-registry) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `0834302b-90d3-45ec-95d1-3e41ec14f7c6` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-11-27` |
| Modified | `2024-11-27` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
