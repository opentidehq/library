[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - App registration persistence

*Threat vector · `threat::1.0` · version 2 · modified 2025-09-04 · TLP:CLEAR*

Azure app registration persistence is a technique where adversaries exploit Azure 
Active Directory (Azure AD) app registration and OAuth application features to maintain 
long-term, often covert, access to a cloud environment. This threat vector is increasingly 
targeted due to the power and longevity of permissions granted to registered applications, 
and the often-overlooked persistence such registrations can provide—even after the 
original user or use case is no longer present.

## How the Threat Works

- **App Registration**: In Azure AD, app registration allows third-party or custom 
applications to integrate with Microsoft 365 or Azure resources. These apps can 
be granted permissions—sometimes highly privileged—to access data, send emails, 
or even manage resources.
- **Persistence Mechanism**: Once an app is registered and consented to (either by a user or administrator), 
it can retain its permissions indefinitely, unless specifically revoked. Attackers 
exploit this by registering their own applications or adding malicious credentials 
to existing ones, ensuring continued access even if user passwords are reset or 
accounts are disabled.
- **Credential Abuse**: Attackers can add new secrets or certificates to an app 
registration (service principal), allowing them to authenticate as the app without 
needing to compromise user credentials again.

## Attack Scenarios

- **Compromising a User or Admin Account**: Attackers first compromise a user or 
administrator account, often via phishing, password spraying, or MFA fatigue attacks.
- **Registering or Manipulating an App**: With access, they either register a new 
OAuth application or add credentials to an existing one. They may grant the app 
excessive permissions, such as the ability to read emails, access files, or manage 
resources.
- **Maintaining Access**: Even if the original compromised account is remediated, 
the attacker’s app can continue to operate using its own credentials, providing 
a persistent backdoor into the environment.
- **Abuse Examples**:
  - Deploying resources (e.g., virtual machines for cryptomining) and incurring 
  significant costs for the victim.
  - Exfiltrating sensitive data from SharePoint, OneDrive, or mailboxes.
  - Launching internal phishing or malware campaigns using the victim’s cloud infrastructure.

## Real-World Examples

- **Storm-1283 Campaign**: Microsoft observed threat actors using compromised accounts 
to register OAuth apps, grant them Contributor roles, and deploy virtual machines 
for cryptomining. The attackers added secrets to both new and existing applications, 
maintaining access and causing substantial financial damage.
- **Supply Chain Attacks**: Attackers with administrator access to a publisher tenant 
can add malicious credentials to legitimate multi-tenant applications, enabling 
unauthorised access to customer environments even if the original administrator 
is removed.
- **Internal Phishing**: Attackers have registered apps to upload and share malicious 
files internally, leveraging default consent settings to spread laterally within 
organisations.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Entra ID, Orchestration::Kubernetes, Web Servers, Azure::Compute::Virtual Machines, Serverless, Email, Application Layer::HTTP, Database Management::PostgreSQL, Database Management::MongoDB, Security::SAML |
| ATT&CK | [`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation<br>[`T1566.003`](https://attack.mitre.org/techniques/T1566/003) Phishing: Spearphishing via Service |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need to compromise user or administrator credentials that have permissions 
to register or modify applications within Microsoft Entra ID (Azure AD).

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather User<br>Information +4"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing with an<br>attachment extension .rdp<br>+3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>this threat"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Elevated Access<br>Toggle +4"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+5"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +1"])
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
    class kc1,kc3,kc4,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Spoofing<br>Tampering<br>Repudiation<br>Infrastructure Compromise<br>Information Disclosure<br>Elevation of privilege<br>Modify configuration<br>Modify privileges<br>Modify data | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Modify privileges or permissions<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Web Servers | HTTP servers and reverse proxies |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Email | Email infrastructure and services |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Database Management::PostgreSQL | PostgreSQL open-source relational database |
| Database Management::MongoDB | MongoDB NoSQL document database |
| Security::SAML | Security Assertion Markup Language protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1566.003`](https://attack.mitre.org/techniques/T1566/003) | Phishing: Spearphishing via Service | Initial Access | *No rule* | Adversaries may send spearphishing messages via third-party services in an attempt to gain access to victim systems. |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - App registration persistence
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Azure - Gather User<br>Information"}}
        thr8{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr9{{"Azure - Gather Victim Data"}}
        thr10{{"Azure - Gather Application<br>Information"}}
        thr30{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr23{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr25{{"Social engineering attack<br>using Microsoft Teams"}}
        thr26{{"Spearphishing Attachment"}}
        thr27{{"Spearphishing Link"}}
    end
    subgraph lane3["Social Engineering"]
        thr24{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr1{{"Azure - App registration<br>persistence"}}
        thr3{{"Azure - Key Vault<br>persistence"}}
        thr21{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr22{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr18{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr2{{"Azure - Elevated Access<br>Toggle"}}
        thr7{{"Azure app registration -<br>privilege escalation"}}
        thr11{{"Azure - Principal<br>Impersonation"}}
        thr14{{"Azure AD Connect abuse"}}
        thr33{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr15{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr32{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr5{{"Azure - Valid Credentials"}}
        thr6{{"Azure - Service Principal<br>Secret Reveal"}}
        thr13{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr16{{"Ghost logins attempts"}}
        thr28{{"SIM-card swapping"}}
        thr29{{"MFA Bypass Techniques"}}
    end
    subgraph lane9["Lateral Movement"]
        thr12{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr31{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr17{{"Azure - Hijack Entra ID<br>Applications"}}
        thr20{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr19{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr1 -.->|"enabled"| thr6
    thr7 -.->|"enabled"| thr6
    thr6 -.->|"enabled"| thr8
    thr6 -.->|"enabled"| thr9
    thr6 -.->|"enabled"| thr10
    thr6 -.->|"enabled"| thr11
    thr6 ==>|"implemented"| thr5
    thr5 -->|"precedes"| thr1
    thr5 -->|"precedes"| thr12
    thr5 -->|"precedes"| thr13
    thr5 -->|"precedes"| thr14
    thr5 -->|"precedes"| thr15
    thr5 -->|"precedes"| thr16
    thr5 -->|"precedes"| thr17
    thr5 -->|"precedes"| thr18
    thr5 -->|"precedes"| thr19
    thr5 -->|"precedes"| thr20
    thr5 -->|"precedes"| thr21
    thr5 -->|"precedes"| thr22
    thr23 -->|"precedes"| thr4
    thr24 -->|"precedes"| thr4
    thr25 -->|"precedes"| thr4
    thr26 ==>|"implemented"| thr23
    thr24 -->|"precedes"| thr27
    thr24 -->|"precedes"| thr26
    thr24 -->|"precedes"| thr28
    thr29 ==>|"implemented"| thr28
    thr29 ==>|"implemented"| thr13
    thr14 -.->|"enabled"| thr5
    thr29 ==>|"implemented"| thr16
    thr27 -->|"precedes"| thr8
    thr26 -->|"precedes"| thr8
    thr9 -->|"precedes"| thr26
    thr9 -->|"precedes"| thr27
    thr10 -.->|"enabled"| thr30
    thr10 -.->|"enabled"| thr8
    thr31 -.->|"enabled"| thr10
    thr7 -.->|"enabled"| thr10
    thr30 -->|"precedes"| thr12
    thr30 -->|"precedes"| thr32
    thr30 -->|"precedes"| thr33
    thr32 -.->|"enabled"| thr30
    thr32 -.->|"enabled"| thr5
    thr7 -.->|"enabled"| thr11
    thr7 -.->|"enabled"| thr5
    thr11 -->|"precedes"| thr5
    thr11 -->|"precedes"| thr10
    thr7 -->|"precedes"| thr1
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
    style lane10 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Azure app registration - privilege escalation](azure-app-registration-privilege-escalation.md) | sequence | Adversaries need access to an identity (user account or service principal) with sufficient permissions to create, modify, or assign roles to app registrations or service principals. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2023/12/12/threat-actors-misuse-oauth-applications-to-automate-financially-driven-attacks/](https://www.microsoft.com/en-us/security/blog/2023/12/12/threat-actors-misuse-oauth-applications-to-automate-financially-driven-attacks/) |
| Public | 2 | [https://www.truesec.com/hub/blog/using-a-legitimate-application-to-create-persistence-and-initiate-email-campaigns](https://www.truesec.com/hub/blog/using-a-legitimate-application-to-create-persistence-and-initiate-email-campaigns) |
| Public | 3 | [https://www.secureworks.com/research/abusing-azure-application-credentials-to-attack-supply-chains](https://www.secureworks.com/research/abusing-azure-application-credentials-to-attack-supply-chains) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `5d43ef75-4637-4a75-b1ed-6716052cff0e` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-06-02` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
