[Catalogue](../README.md) / [Threat vectors](README.md)

# Persistence with Azure Automanage Machine Configuration

*Threat vector · `threat::1.0` · version 2 · modified 2023-01-06 · TLP:CLEAR*

Azure Policy enables administrators to define, enforce and remediate
configuration standards on Azure resources and even on non Azure assets
using Azure Arc. One key feature, that was released in 2021, is the
guest configuration feature of Azure Policy. Azure Policy Guest 
Configuration is now called Azure Automanage Machine Configuration. 

Adversaries may use this functionality to gain persistence in an Azure 
environment if they have gained the necessary permissions within the 
subscription. And since Azure VMs are in many cases directly integrated 
in the on-Premises Active Directory it is possible to gain additional 
access there.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Azure, Azure::Compute::Virtual Machines |
| ATT&CK | [`T1484.001`](https://attack.mitre.org/techniques/T1484/001) Domain or Tenant Policy Modification: Group Policy Modification |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The adversary needs the owner access role on the targeted Azure 
Subscription to apply the Azure Policy and grant permissions for
the system-managed identities.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Malicious container image<br>deployed +2"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>this threat"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Principal<br>Impersonation +3"])
        kc12(["Execution<br>Azure - Managed Device<br>Scripting +4"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+4"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Data Breach<br>Impairement | Business disruption<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Infrastructure Compromise<br>Dwelling<br>Modify privileges | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Modify privileges or permissions |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1484.001`](https://attack.mitre.org/techniques/T1484/001) | Domain or Tenant Policy Modification: Group Policy Modification | Privilege Escalation, Defense Impairment | *No rule* | Adversaries may modify Group Policy Objects (GPOs) to subvert the intended discretionary access controls for a domain, usually with the intention of escalating privileges on the domain. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Persistence with Azure Automanage Machine Configuration
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Azure - Gather Role<br>Information"}}
        thr5{{"Azure - Gather Resource<br>Data"}}
        thr9{{"Azure - Gather Application<br>Information"}}
        thr10{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr26{{"Malicious container image<br>deployed"}}
        thr31{{"Spearphishing Link"}}
        thr32{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr1{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr7{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr17{{"Azure - App registration<br>persistence"}}
        thr24{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr21{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr12{{"Azure - Principal<br>Impersonation"}}
        thr16{{"Azure AD Connect abuse"}}
        thr27{{"Cloud IAM role assumption"}}
        thr29{{"Azure app registration -<br>privilege escalation"}}
    end
    subgraph lane6["Execution"]
        thr2{{"Azure - Managed Device<br>Scripting"}}
        thr3{{"Code execution via custom<br>script extensions in Azure"}}
        thr14{{"Azure - Unmanaged<br>Scripting"}}
        thr18{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr25{{"Azure - Virtual Machine<br>Scripting"}}
    end
    subgraph lane7["Credential Access"]
        thr6{{"Azure - Valid Credentials"}}
        thr11{{"Azure - Steal Service<br>Principal Certificate"}}
        thr15{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr19{{"Ghost logins attempts"}}
        thr28{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr13{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr30{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr33{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr20{{"Azure - Hijack Entra ID<br>Applications"}}
        thr23{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr8{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr22{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr6 -->|"precedes"| thr2
    thr7 -->|"precedes"| thr1
    thr7 -->|"precedes"| thr6
    thr7 -->|"precedes"| thr3
    thr7 -->|"precedes"| thr8
    thr7 -.->|"enabled"| thr9
    thr7 -.->|"enabled"| thr5
    thr7 -.->|"enabled"| thr10
    thr11 -->|"precedes"| thr1
    thr11 -->|"precedes"| thr3
    thr4 -->|"precedes"| thr11
    thr5 -->|"precedes"| thr11
    thr6 -->|"precedes"| thr11
    thr11 -.->|"enabled"| thr12
    thr11 -.->|"enabled"| thr10
    thr11 -.->|"enabled"| thr13
    thr14 -->|"precedes"| thr1
    thr14 -->|"precedes"| thr3
    thr14 -->|"precedes"| thr8
    thr4 -->|"precedes"| thr14
    thr5 -->|"precedes"| thr14
    thr6 -->|"precedes"| thr14
    thr6 -->|"precedes"| thr1
    thr6 -->|"precedes"| thr13
    thr6 -->|"precedes"| thr15
    thr6 -->|"precedes"| thr16
    thr6 -->|"precedes"| thr17
    thr6 -->|"precedes"| thr18
    thr6 -->|"precedes"| thr19
    thr6 -->|"precedes"| thr20
    thr6 -->|"precedes"| thr21
    thr6 -->|"precedes"| thr22
    thr6 -->|"precedes"| thr23
    thr6 -->|"precedes"| thr24
    thr25 -->|"precedes"| thr1
    thr25 -->|"precedes"| thr3
    thr25 -->|"precedes"| thr8
    thr25 -->|"precedes"| thr26
    thr4 -->|"precedes"| thr25
    thr5 -->|"precedes"| thr25
    thr6 -->|"precedes"| thr25
    thr4 -->|"precedes"| thr13
    thr4 -->|"precedes"| thr3
    thr4 -->|"precedes"| thr27
    thr3 -.->|"enabled"| thr4
    thr3 -.->|"enabled"| thr6
    thr28 ==>|"implemented"| thr15
    thr16 -.->|"enabled"| thr6
    thr29 -->|"precedes"| thr17
    thr29 -.->|"enabled"| thr12
    thr29 -.->|"enabled"| thr6
    thr29 -.->|"enabled"| thr9
    thr12 -->|"precedes"| thr6
    thr12 -->|"precedes"| thr9
    thr28 ==>|"implemented"| thr19
    thr9 -.->|"enabled"| thr4
    thr9 -.->|"enabled"| thr10
    thr30 -.->|"enabled"| thr9
    thr31 -->|"precedes"| thr10
    thr32 -->|"precedes"| thr10
    thr15 -->|"precedes"| thr5
    thr33 -->|"precedes"| thr5
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane8 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane9 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://cloudbrothers.info/azure-persistence-azure-policy-guest-configuration/#:\~:text=Azure%20Policy%20enables%20administrators%20to,configuration%20feature%20of%20Azure%20Policy.](https://cloudbrothers.info/azure-persistence-azure-policy-guest-configuration/#:~:text=Azure%20Policy%20enables%20administrators%20to,configuration%20feature%20of%20Azure%20Policy.) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `23f6a192-a25d-48b8-a235-7bb55e483682` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-04-28` |
| Modified | `2023-01-06` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
