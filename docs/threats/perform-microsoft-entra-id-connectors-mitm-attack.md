[Catalogue](../README.md) / [Threat vectors](README.md)

# Perform Microsoft Entra ID connectors MITM attack

*Threat vector · `threat::1.0` · version 1 · modified 2024-04-30 · TLP:CLEAR*

These connectors facilitate outbound connections to the Microsoft Entra Private 
Access and application proxy services. They must be installed on a Windows Server 
with access to backend resources. Connectors can be organized into groups to handle 
traffic to specific resources, enhancing management and optimization.  

The risks of man-in-the-middle attacks on Microsoft Entra ID connectors include the 
interception of sensitive information such as authentication tokens, usernames, passwords, 
and authentication artifacts like session cookies. Adversaries can capture this data, 
mimic legitimate users, and potentially bypass multifactor authentication requirements. 
This poses a significant threat to data confidentiality, integrity, and privacy within 
the Microsoft Entra ecosystem. 

Likewise, common techniques used in man-in-the-middle attacks on Microsoft Entra ID connectors include:

- Phishing Attacks
- Session Hijacking
- DNS Spoofing
- OAuth Application Manipulation
- DNS-over-HTTPS
- Cookie Theft
- Business Email Compromise (BEC) Attacks

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Collection |
| Surface | Microsoft::Microsoft 365, File Sharing, Azure, Windows::Desktop, Microsoft::System Center, AWS::Compute::EC2, Web Servers |
| ATT&CK | [`T1557`](https://attack.mitre.org/techniques/T1557) Adversary-in-the-Middle |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The threat actors would need to access the credentials of the users or administrators 
interacting with the connectors. This could be achieved through phishing techniques, 
social engineering, or other forms of credential theft.

**Kill chain** (phase 15 of 18, stage Action on Objectives): … Credential Access → Lateral Movement → **Collection** → Exfiltration → Impact …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Application<br>Information +2"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - App registration<br>persistence +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +1"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc12,kc13,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>IP Loss<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Information Disclosure<br>Infrastructure Compromise | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| File Sharing | Cloud file sharing and storage services |
| Azure | Microsoft Azure cloud platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| Web Servers | HTTP servers and reverse proxies |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1557`](https://attack.mitre.org/techniques/T1557) | Adversary-in-the-Middle | Credential Access, Collection | *No rule* | Adversaries may attempt to position themselves between two or more networked devices using an adversary-in-the-middle (AiTM) technique to support follow-on behaviors such as [Network Sniffing](https://attack.mitre.org/techniques/T1040)… |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Perform Microsoft Entra ID connectors MITM attack
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr17{{"Azure - Gather Application<br>Information"}}
        thr18{{"Azure - Gather Role<br>Information"}}
        thr19{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr23{{"Spearphishing Link"}}
        thr24{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Azure - App registration<br>persistence"}}
        thr12{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr13{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr10{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr5{{"Azure AD Connect abuse"}}
        thr15{{"Azure app registration -<br>privilege escalation"}}
        thr16{{"Azure - Principal<br>Impersonation"}}
        thr22{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr7{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr21{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr2{{"Azure - Valid Credentials"}}
        thr4{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr8{{"Ghost logins attempts"}}
        thr14{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr3{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr20{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr1{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
        thr9{{"Azure - Hijack Entra ID<br>Applications"}}
    end
    thr11{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr2 -->|"precedes"| thr5
    thr2 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr7
    thr2 -->|"precedes"| thr8
    thr2 -->|"precedes"| thr9
    thr2 -->|"precedes"| thr10
    thr2 -->|"precedes"| thr11
    thr2 -->|"precedes"| thr12
    thr2 -->|"precedes"| thr13
    thr14 ==>|"implemented"| thr4
    thr5 -.->|"enabled"| thr2
    thr15 -->|"precedes"| thr6
    thr15 -.->|"enabled"| thr16
    thr15 -.->|"enabled"| thr2
    thr15 -.->|"enabled"| thr17
    thr16 -->|"precedes"| thr2
    thr16 -->|"precedes"| thr17
    thr14 ==>|"implemented"| thr8
    thr17 -.->|"enabled"| thr18
    thr17 -.->|"enabled"| thr19
    thr20 -.->|"enabled"| thr17
    thr18 -->|"precedes"| thr3
    thr18 -->|"precedes"| thr21
    thr18 -->|"precedes"| thr22
    thr21 -.->|"enabled"| thr18
    thr21 -.->|"enabled"| thr2
    thr23 -->|"precedes"| thr19
    thr24 -->|"precedes"| thr19
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24 threat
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
| Public | 1 | [https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-pta-security-deep-dive](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-pta-security-deep-dive) |
| Public | 2 | [https://learn.microsoft.com/en-us/entra/global-secure-access/concept-connectors](https://learn.microsoft.com/en-us/entra/global-secure-access/concept-connectors) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `f18be76e-f2b3-410a-80c5-d67e7b8e7b03` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-04-30` |
| Modified | `2024-04-30` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
