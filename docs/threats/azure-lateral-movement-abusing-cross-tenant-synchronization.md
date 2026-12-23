[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Lateral movement abusing Cross-Tenant Synchronization

*Threat vector · `threat::1.0` · version 2 · modified 2025-01-01 · TLP:CLEAR*

When configuring CTS, an Azure source tenant will be synchronized with a target tenant, 
where users from the source can automatically be synchronized to the target tenant. 
When synchronizing users, the user is only pushed from the source and not pulled 
from the target, making this a one-sided synchronization.

However, if improperly configured, attackers who have already compromised a tenant and gained
elevated privileges may exploit this feature, to move laterally to other connected tenants.

Attackers must look for tenants with 'Outbound Sync' enabled, which allows syncing
to other tenants. Next step is to locate the app used for CTS syncing and modify
its configuration to add the compromised user into its sync scope,
gaining access to the other tenant's network.

This allows the threat actor to achieve lateral movement without requiring new user credentials.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Command & Control |
| Surface | Azure, Azure::Security::Entra ID, Azure::Compute::Kubernetes Service, AWS::Storage, AWS::Compute::EC2 |
| ATT&CK | [`T1021.007`](https://attack.mitre.org/techniques/T1021/007) Remote Services: Cloud Services |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attackers must have compromised a tenant and gained elevated privileges

**Kill chain** (phase 8 of 18, stage Initial Foothold): … Persistence → Defense Evasion → **Command & Control** → Pivoting → Discovery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound<br>+4"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - External Entity<br>Access +4"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>this threat"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Elevated Access<br>Toggle +4"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+4"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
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
    class kc8 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc8 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc4,kc6,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Lose Capabilities<br>Data Breach<br>Reputational Damages | Business disruption<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Modify configuration | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Modify configuration or services |
| Viability | Environment dependent | Depends |
| Kill chain | Command & Control | Techniques that allow attackers to communicate with controlled systems within a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Azure::Compute::Kubernetes Service | Azure Kubernetes Service (AKS) |
| AWS::Storage | AWS storage services |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1021.007`](https://attack.mitre.org/techniques/T1021/007) | Remote Services: Cloud Services | Lateral Movement | *No rule* | Adversaries may log into accessible cloud services within a compromised environment using [Valid Accounts](https://attack.mitre.org/techniques/T1078) that are synchronized with or federated to on-premises user identities. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Lateral movement abusing Cross-Tenant Synchronization
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr6{{"Azure - Gather Victim Data"}}
        thr7{{"Azure - Gather User<br>Information"}}
        thr30{{"Azure - Gather Application<br>Information"}}
        thr31{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr20{{"Spearphishing Link"}}
        thr21{{"Spearphishing Attachment"}}
        thr23{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr25{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr24{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr2{{"Azure - External Entity<br>Access"}}
        thr12{{"Azure - App registration<br>persistence"}}
        thr18{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr19{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr22{{"Azure - Key Vault<br>persistence"}}
    end
    subgraph lane5["Command & Control"]
        thr1{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr5{{"Azure - Elevated Access<br>Toggle"}}
        thr11{{"Azure AD Connect abuse"}}
        thr28{{"Azure app registration -<br>privilege escalation"}}
        thr29{{"Azure - Principal<br>Impersonation"}}
        thr34{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr13{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr33{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr10{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr14{{"Ghost logins attempts"}}
        thr26{{"SIM-card swapping"}}
        thr27{{"MFA Bypass Techniques"}}
    end
    subgraph lane9["Lateral Movement"]
        thr3{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr9{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr32{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr15{{"Azure - Hijack Entra ID<br>Applications"}}
        thr17{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr16{{"MS 365 admin compromised<br>account"}}
    thr2 <-.->|"synergize"| thr1
    thr2 <-.->|"synergize"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -.->|"enabled"| thr7
    thr2 ==>|"implemented"| thr8
    thr2 ==>|"implemented"| thr6
    thr8 -->|"precedes"| thr1
    thr8 -->|"precedes"| thr9
    thr8 -->|"precedes"| thr10
    thr8 -->|"precedes"| thr11
    thr8 -->|"precedes"| thr12
    thr8 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr14
    thr8 -->|"precedes"| thr15
    thr8 -->|"precedes"| thr16
    thr8 -->|"precedes"| thr17
    thr8 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr19
    thr20 -->|"precedes"| thr4
    thr21 -->|"precedes"| thr4
    thr7 -->|"precedes"| thr5
    thr8 -->|"precedes"| thr5
    thr5 -->|"precedes"| thr12
    thr5 -->|"precedes"| thr22
    thr23 -->|"precedes"| thr7
    thr24 -->|"precedes"| thr7
    thr25 -->|"precedes"| thr7
    thr21 ==>|"implemented"| thr23
    thr24 -->|"precedes"| thr20
    thr24 -->|"precedes"| thr21
    thr24 -->|"precedes"| thr26
    thr27 ==>|"implemented"| thr26
    thr27 ==>|"implemented"| thr10
    thr11 -.->|"enabled"| thr8
    thr28 -->|"precedes"| thr12
    thr28 -.->|"enabled"| thr29
    thr28 -.->|"enabled"| thr8
    thr28 -.->|"enabled"| thr30
    thr29 -->|"precedes"| thr8
    thr29 -->|"precedes"| thr30
    thr27 ==>|"implemented"| thr14
    thr30 -.->|"enabled"| thr31
    thr30 -.->|"enabled"| thr4
    thr32 -.->|"enabled"| thr30
    thr31 -->|"precedes"| thr9
    thr31 -->|"precedes"| thr33
    thr31 -->|"precedes"| thr34
    thr33 -.->|"enabled"| thr31
    thr33 -.->|"enabled"| thr8
    thr6 -->|"precedes"| thr21
    thr6 -->|"precedes"| thr20
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34 threat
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
    style lane10 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.vectra.ai/blogpost/microsoft-cross-tenant-synchronization](https://www.vectra.ai/blogpost/microsoft-cross-tenant-synchronization) |
| Public | 2 | [https://invictus-ir.medium.com/incident-response-in-azure-c3830e7783af](https://invictus-ir.medium.com/incident-response-in-azure-c3830e7783af) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2fd1cddb-c66d-4a99-9779-31e32b67495e` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-08-07` |
| Modified | `2025-01-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
