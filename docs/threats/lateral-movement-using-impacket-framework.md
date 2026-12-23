[Catalogue](../README.md) / [Threat vectors](README.md)

# Lateral movement using Impacket framework

*Threat vector · `threat::1.0` · version 1 · modified 2024-09-18 · TLP:CLEAR*

Threat actors conduct lateral movement with valid network credentials
obtained from credential harvesting. To conduct lateral movement more
efficiently, they typically use modules from the publicly available
Impacket framework ref [1].    

Some of the activities during the lateral movement might be:

- Enumerate the volume of a device (example: PS get-volume), 
  access volumes via network shares like \\127.0.0.1\ADMINS$\__  
- Copying critical registry hives that contain password hashes
  and computer information.  
- Downloading files directly from actor-owned infrastructure
  (example: cmdlet: DownloadFile)  
- Extract both system and security event logs into operational
  directory (example: Win32_NTEventlogFile cmdlet) 

Variety of reports and analysis show that the threat actor commonly
deletes files used during operational phases seen in lateral movement.

In some cases the threat actors may try to manipulate the Group Policies
to hide their traces. For example, the registries which are related to
the access of the System Registries. They may also try to turn off `Audit
object access` for successful and failed access events. ref [2, 3]

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Localised incident |
| Kill chain | Credential Access |
| Surface | Windows, Customer Support, Windows::Desktop |
| Actors | [Enterprise] Ember Bear, DEV-0586 |
| ATT&CK | [`T1021`](https://attack.mitre.org/techniques/T1021) Remote Services<br>[`T1059.001`](https://attack.mitre.org/techniques/T1059/001) Command and Scripting Interpreter: PowerShell<br>[`T1552.002`](https://attack.mitre.org/techniques/T1552/002) Unsecured Credentials: Credentials in Registry |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs initial access to move laterally through the network.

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
        kc10(["Discovery<br>Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"])
        kc11(["Privilege Escalation<br>Admin SMB shares privilege<br>escalation exploit"])
        kc12(["Execution"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Move laterally with SMB by<br>abusing WMI"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc10,kc11,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Identity Theft<br>Business disruption<br>Impairement<br>Nuisance | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Dwelling<br>Elevation of privilege | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Customer Support | Customer support and helpdesk platforms |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Ember Bear](https://attack.mitre.org/groups/G1003)<br>*also UNC2589, Bleeding Bear, DEV-0586, Cadet Blizzard and 2 more* | `att&ck::G1003` | att&ck | [Ember Bear](https://attack.mitre.org/groups/G1003) is a Russian state-sponsored cyber espionage group that has been active since at least 2020, linked to Russia's General Staff Main Intelligence Directorate (GRU) 161st Specialist… |
| DEV-0586 | `misp::a5f64c1a-c829-4855-903d-e0ff2098b2d7` | misp | MSTIC has not found any notable associations between this observed activity, tracked as DEV-0586, and other known activity groups. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059.001`](https://attack.mitre.org/techniques/T1059/001) | Command and Scripting Interpreter: PowerShell | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may abuse PowerShell commands and scripts for execution. |
| [`T1552.002`](https://attack.mitre.org/techniques/T1552/002) | Unsecured Credentials: Credentials in Registry | Credential Access | *No rule* | Adversaries may search the Registry on compromised systems for insecurely stored credentials. |
| [`T1021`](https://attack.mitre.org/techniques/T1021) | Remote Services | Lateral Movement | *No rule* | Adversaries may use [Valid Accounts](https://attack.mitre.org/techniques/T1078) to log into a service that accepts remote connections, such as telnet, SSH, and VNC. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Lateral movement using Impacket framework
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Discovery"]
        thr4{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr2{{"Admin SMB shares privilege<br>escalation exploit"}}
    end
    subgraph lane3["Credential Access"]
        thr1{{"Lateral movement using<br>Impacket framework"}}
    end
    subgraph lane4["Lateral Movement"]
        thr3{{"Move laterally with SMB by<br>abusing WMI"}}
    end
    thr1 ==>|"implemented"| thr2
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr1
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

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Abusing Lolbins to Enumerate Local and Domain Accounts and Groups](abusing-lolbins-to-enumerate-local-and-domain-accounts-and-groups.md) | sequence | A threat actor commonly utilizes living-off-the-land techniques after gaining initial access to move laterally through the network. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2023/06/14/cadet-blizzard-emerges-as-a-novel-and-distinct-russian-threat-actor/](https://www.microsoft.com/en-us/security/blog/2023/06/14/cadet-blizzard-emerges-as-a-novel-and-distinct-russian-threat-actor/) |
| Public | 2 | [https://medium.com/threatpunter/detecting-attempts-to-steal-passwords-from-the-registry-7512674487f8](https://medium.com/threatpunter/detecting-attempts-to-steal-passwords-from-the-registry-7512674487f8) |
| Public | 3 | [https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/basic-audit-object-access](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/basic-audit-object-access) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `75415bc5-6615-487e-a69c-7a4ffc196996` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-09-17` |
| Modified | `2024-09-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
