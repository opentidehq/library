[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Hijack Entra ID Applications

*Threat vector · `threat::1.0` · version 3 · modified 2025-10-01 · TLP:CLEAR*

Hijacking an application (by adding a rogue secret or certificate) with granted permissions 
will allow the attacker to access data that is normally protected by MFA requirements.
Modification of an application via the browser - The attacker connected to the 
Azure Portal with a web browser and added a new secret to an App Registration that
had permissions to read all mail. There is no supported way to add a credential 
to an Enterprise Application (service principal) via the browser.
Modification of an application via PowerShell - The attacker connected to the Microsoft 
365 tenant using Azure AD PowerShell. Once connected they added certificates to App 
Registrations and Enterprise Applications that had the mail.read and files.read permission.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Substantial incident |
| Kill chain | Collection |
| Surface | Azure, Azure::Security::Entra ID, Entra ID |
| Actors | [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1114`](https://attack.mitre.org/techniques/T1114) Email Collection<br>[`T1114.002`](https://attack.mitre.org/techniques/T1114/002) Email Collection: Remote Email Collection<br>[`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** The threat actor first needs to compromise an account with a privileged 
directory role that was granted the ability to modify Enterprise Applications 
or Application Registrations. A frequently targeted role was the Application 
Administrator, because it allowed complete control over applications in Azure AD.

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
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach<br>IP Loss<br>National Security | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>The vector execution will expose or destroy such sufficient critical information infrastructure that the country will have to intervene due to loss to key national or international functions. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1114`](https://attack.mitre.org/techniques/T1114) | Email Collection | Collection | *No rule* | Adversaries may target user email to collect sensitive information. |
| [`T1114.002`](https://attack.mitre.org/techniques/T1114/002) | Email Collection: Remote Email Collection | Collection | *No rule* | Adversaries may target an Exchange server, Office 365, or Google Workspace to collect sensitive information. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Hijack Entra ID Applications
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
        thr9{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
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
        thr1{{"Azure - Hijack Entra ID<br>Applications"}}
        thr11{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr10{{"MS 365 admin compromised<br>account"}}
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

## Metadata

| Field | Value |
| --- | --- |
| UUID | `78d5e363-14db-40c0-a1c4-4ba02a3e60d4` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2022-03-17` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
