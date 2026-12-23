[Catalogue](../README.md) / [Threat vectors](README.md)

# Files retrieved via SMB connection

*Threat vector · `threat::1.0` · version 2 · modified 2023-10-06 · TLP:CLEAR*

### The SMB Protocol
SMB stands for Server Message Block. It is a network protocol used to 
share data between computers and devices on a local or wide area network. 
The protocol allows local network computers to interact with file shares.

Threat actors frequently exploit SMB for their nefarious activities. 
One common tactic involves leveraging SMB to interact with file shares, including Microsoft Sharepoints, OneDrive or some NAS servers. 
In doing so, adversaries can pull malicious files from compromised endpoints, 
paving the way for the execution of additional malicious code. 
This method poses a significant threat, as it allows for the clandestine transfer of harmful files between systems, 
thereby supporting lateral movement within the network. 
Threat actors may exploit inherent file sharing protocols like SMB/Windows Admin Shares, 
either to connected network shares or through authenticated connections via Remote Desktop Protocol.

Moreover, the embedding of files can serve as a vector for initiating SMB connections. 
For instance, embedded files containing links executed by Office applications may establish 
connections with SMB servers under the threat actor's control. This technique allows threat actors to exploit unsuspecting users, 
initiating SMB connections that may lead to the execution of malicious code.

In a more advanced scenario, threat actors might specify a malicious server, 
directing the SMB protocol to facilitate further code execution. 
This strategic move enables them to retrieve various types of files, potentially leading to widespread infection across entire machines within the network. 
The ability to specify a malicious server amplifies the threat, 
as it allows threat actors to exercise greater control over the execution and distribution of harmful payloads, posing a severe risk to the overall security of the network.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Delivery |
| Surface | Windows, Microsoft::Microsoft 365, Windows::Desktop, Web Servers |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Blue Mockingbird, [Enterprise] APT41, APT41, [Enterprise] APT28, APT28 |
| ATT&CK | [`T1570`](https://attack.mitre.org/techniques/T1570) Lateral Tool Transfer<br>[`T1021.002`](https://attack.mitre.org/techniques/T1021/002) Remote Services: SMB/Windows Admin Shares<br>[`T1021.007`](https://attack.mitre.org/techniques/T1021/007) Remote Services: Cloud Services |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Iniating a SMB connection requires a valid user account which imply
that the endpoint is already infected.

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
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
    class kc3 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc3 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Dwelling<br>Software installation<br>Elevation of privilege | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Software installation or code modification<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Blue Mockingbird](https://attack.mitre.org/groups/G0108) | `att&ck::G0108` | att&ck | [Blue Mockingbird](https://attack.mitre.org/groups/G0108) is a cluster of observed activity involving Monero cryptocurrency-mining payloads in dynamic-link library (DLL) form on Windows systems. |
| [[Enterprise] APT41](https://attack.mitre.org/groups/G0096)<br>*also Wicked Panda, Brass Typhoon, BARIUM* | `att&ck::G0096` | att&ck | [APT41](https://attack.mitre.org/groups/G0096) is a threat group that researchers have assessed as Chinese state-sponsored espionage group that also conducts financially-motivated operations. |
| APT41 | `misp::9c124874-042d-48cd-b72b-ccdc51ecbbd6` | misp | APT41 is a prolific cyber threat group that carries out Chinese state-sponsored espionage activity in addition to financially motivated activity potentially outside of state control. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1021.002`](https://attack.mitre.org/techniques/T1021/002) | Remote Services: SMB/Windows Admin Shares | Lateral Movement | *No rule* | Adversaries may use [Valid Accounts](https://attack.mitre.org/techniques/T1078) to interact with a remote network share using Server Message Block (SMB). |
| [`T1021.007`](https://attack.mitre.org/techniques/T1021/007) | Remote Services: Cloud Services | Lateral Movement | *No rule* | Adversaries may log into accessible cloud services within a compromised environment using [Valid Accounts](https://attack.mitre.org/techniques/T1078) that are synchronized with or federated to on-premises user identities. |
| [`T1570`](https://attack.mitre.org/techniques/T1570) | Lateral Tool Transfer | Lateral Movement | *No rule* | Adversaries may transfer tools or other files between systems in a compromised environment. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.malwarebytes.com/blog/news/2018/12/how-threat-actors-are-using-smb-vulnerabilities](https://www.malwarebytes.com/blog/news/2018/12/how-threat-actors-are-using-smb-vulnerabilities) |
| Public | 2 | [https://www.makeuseof.com/what-is-smb-protocol-and-what-are-its-risks/](https://www.makeuseof.com/what-is-smb-protocol-and-what-are-its-risks/) |
| Public | 3 | [https://twitter.com/r00tbsd/status/1679042071477338114](https://twitter.com/r00tbsd/status/1679042071477338114) |
| Public | 4 | [https://blogs.blackberry.com/en/2023/07/romcom-targets-ukraine-nato-membership-talks-at-nato-summit](https://blogs.blackberry.com/en/2023/07/romcom-targets-ukraine-nato-membership-talks-at-nato-summit) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `f79a55a2-95bf-446d-a667-1bcf00f1b9f1` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-07-17` |
| Modified | `2023-10-06` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
