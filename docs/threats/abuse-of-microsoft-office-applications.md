[Catalogue](../README.md) / [Threat vectors](README.md)

# Abuse of Microsoft Office Applications

*Threat vector · `threat::1.0` · version 1 · modified 2024-10-31 · TLP:CLEAR*

An employee named receives an email that appears to be from a trusted business 
partner or colleague. The email contains an office document. The end-user clic on it.

The attached file, is a macro-enabled Word document. It usually pops-up with 
the following message :
"This document was created in an earlier version of Microsoft Word. 
Please click 'Enable Content' above to view the full document."

This message is designed to entice end-user to enable macros or active content, 
which is disabled by default for security reasons.

By clicking ont it, it allows the embedded macro, written in 
Visual Basic for Applications (VBA), to execute without further prompts.

Once executed, the macro initiates a hidden process that launches Windows PowerShell, 
which run:

- Run silently without displaying a window to the user.
- Bypass execution policies that normally restrict script running.
- Connect to an external server controlled by the attacker.
- Download and execute additional malicious code or a payload.

Threat actors may also modify Windows Registry settings related to 
Microsoft Office security.

- Disabling the COM Kill Bit: This involves changing registry values 
that control the activation of certain COM objects or ActiveX controls 
within Office applications. By disabling the "kill bit," the threat actor 
re-enables outdated or vulnerable components that can be exploited.

- Altering Macro Security Settings: Changing registry keys to lower the 
macro security level, allowing macros to run without prompts in the future.

To maintain long-term access to the compromised system, 
the attacker may target Microsoft Outlook.

- Embedding Malicious Code in Outlook's VBA Project:
- The attacker adds VBA code to Outlook's VbaProject.otm file.
This code executes every time Outlook starts, performing actions without the user's knowledge.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Windows, Microsoft::Microsoft 365, Microsoft::SharePoint, Microsoft::Outlook, Email, Windows::Desktop, File Sharing |
| Actors | [Enterprise] APT28, APT28, [Enterprise] APT29, UNC2452, [Enterprise] FIN7, FIN7, [Enterprise] TA505, TA505, [Enterprise] Wizard Spider, UNC1878 |
| ATT&CK | [`T1059.005`](https://attack.mitre.org/techniques/T1059/005) Command and Scripting Interpreter: Visual Basic<br>[`T1204.002`](https://attack.mitre.org/techniques/T1204/002) User Execution: Malicious File<br>[`T1137`](https://attack.mitre.org/techniques/T1137) Office Application Startup<br>[`T1203`](https://attack.mitre.org/techniques/T1203) Exploitation for Client Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Target systems must have Microsoft Office applications installed with macros 
enabled or be susceptible to social engineering tactics that prompt users 
to enable macros or execute malicious content.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Social engineering attack<br>using Microsoft Teams +1"])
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
        kc14(["Lateral Movement<br>Lateral movement via a<br>compromised Teams account"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach<br>IP Loss<br>Identity Theft<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption |
| Leverage | Spoofing<br>Tampering<br>Information Disclosure<br>Elevation of privilege<br>Software installation | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Software installation or code modification |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Microsoft::SharePoint | Microsoft SharePoint document management and collaboration |
| Microsoft::Outlook | Microsoft Outlook email client |
| Email | Email infrastructure and services |
| Windows::Desktop | Microsoft Windows desktop editions |
| File Sharing | Cloud file sharing and storage services |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] TA505](https://attack.mitre.org/groups/G0092)<br>*also Hive0065, Spandex Tempest, CHIMBORAZO* | `att&ck::G0092` | att&ck | [TA505](https://attack.mitre.org/groups/G0092) is a cyber criminal group that has been active since at least 2014. |
| TA505 | `misp::03c80674-35f8-4fe0-be2b-226ed0fcd69f` | misp | TA505, the name given by Proofpoint, has been in the cybercrime business for at least four years. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059.005`](https://attack.mitre.org/techniques/T1059/005) | Command and Scripting Interpreter: Visual Basic | Execution | *No rule* | Adversaries may abuse Visual Basic (VB) for execution. |
| [`T1203`](https://attack.mitre.org/techniques/T1203) | Exploitation for Client Execution | Execution | *No rule* | Adversaries may exploit software vulnerabilities in client applications to execute code. |
| [`T1204.002`](https://attack.mitre.org/techniques/T1204/002) | User Execution: Malicious File | Execution | *No rule* | An adversary may rely upon a user opening a malicious file in order to gain execution. |
| [`T1137`](https://attack.mitre.org/techniques/T1137) | Office Application Startup | Persistence | *No rule* | Adversaries may leverage Microsoft Office-based applications for persistence between startups. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Abuse of Microsoft Office Applications
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr3{{"Social engineering attack<br>using Microsoft Teams"}}
        thr4{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Execution"]
        thr1{{"Abuse of Microsoft Office<br>Applications"}}
    end
    subgraph lane3["Lateral Movement"]
        thr2{{"Lateral movement via a<br>compromised Teams account"}}
    end
    thr1 -.->|"enabled"| thr2
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Spearphishing Attachment](spearphishing-attachment.md) | sequence | Most of malware comes from email attachment and can be executed afterwards |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b663b684-a80f-4570-89b6-2f7faa16fece` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-10-31` |
| Modified | `2024-10-31` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
