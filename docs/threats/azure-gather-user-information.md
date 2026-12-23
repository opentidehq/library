[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Gather User Information

*Threat vector · `threat::1.0` · version 2 · modified 2025-09-04 · TLP:CLEAR*

This technique describes how adversaries obtain information about user accounts 
in Azure Active Directory (AAD), which can be leveraged for further attack planning 
and targeting within a cloud environment.

### Example Attack Scenario

An attacker with limited or no access to an Azure environment targets an organization 
using Azure Active Directory. After they obtain information, attackers then cross-references 
this information with social media profiles and other public data, building a list 
of high-value users and their roles. Armed with these details, the attacker crafts 
targeted phishing campaigns or searches for weak credentials and misconfigurations 
with those accounts. For example, the attacker might use an Azure API such as `Get-AzureADUser` 
to enumerate users if they have a valid credential, or scrape corporate websites 
for employee contact details, inferring Azure AD presence.

### Attack Goals and Impact

- **Primary Goal:** To obtain as much information about users as possible—especially 
privileged or high-value accounts—without alerting defenders.
- **Impact:**
  - Enables targeted social engineering, phishing attacks, and credential stuffing.
  - Helps attackers identify privilege relationships, which aids in lateral movement 
  planning and privilege escalation.
  - Reveals organizational structure, making subsequent attacks more precise and effective.
  - May lead to sensitive data exposure (including personal information if the account 
  is later compromised).

### Attack Flow and Methodology

1. **Discovery & Enumeration:**
  - Attacker passively searches public sources (corporate sites, LinkedIn) for names, 
  roles, group memberships.
  - If attacker obtains a valid account/credential (through phishing or prior compromise), 
  they may use Azure AD enumeration APIs (`Get-AzureADUser`, etc.) to list all 
  users, roles, and privileges.

2. **Data Aggregation:**
  - Combine enumerated internal data (user lists, group memberships) with external 
  information (social media, breached databases).
  - Map relationships and find which users have critical access, such as global 
  administrators, application owners, or service principal managers.

3. **Analysis & Targeting:**
  - Identify users who are most likely susceptible to social engineering (frequently contacted staff, IT helpdesk).
  - Prioritize accounts for further compromise attempts based on access level.

4. **Preparation for Further Attack Phases:**
  - Use gathered user information to launch credential stuffing, spear phishing, 
  consent phishing, or authentication token theft attacks.
  - Attempt further reconnaissance focused on those high-value targets, such as 
  checking group assignment, roles, and recent activity.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, Microsoft::Microsoft 365, Entra ID, AWS::Storage, Azure::Security::Key Vault, Windows::Desktop, Web Servers, Azure::Compute::Virtual Machines, Serverless, Email, Application Layer::HTTP, Security::SAML, Development, Code Repositories, Development::CI/CD, Kerberos |
| Actors | APT28, Kimsuky, Lazarus Group, [Enterprise] Moonstone Sleet, [Enterprise] Volt Typhoon |
| ATT&CK | [`T1589`](https://attack.mitre.org/techniques/T1589) Gather Victim Identity Information<br>[`T1087`](https://attack.mitre.org/techniques/T1087) Account Discovery<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries use publicly accessible endpoints, misconfigured applications, or phishing 
emails to harvest user names, email addresses, job titles, and group memberships.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - App registration<br>persistence +4"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Elevated Access<br>Toggle +4"])
        kc12(["Execution<br>Azure DevOps pipelines +2"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+4"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - Backup Delete"])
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
    class kc1 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc1 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3,kc4,kc6,kc8,kc11,kc12,kc13,kc14,kc15,kc17 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption |
| Leverage | Information Disclosure<br>Spoofing<br>Tampering<br>Elevation of privilege<br>Modify configuration<br>Modify privileges | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Modify privileges or permissions |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| AWS::Storage | AWS storage services |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Email | Email infrastructure and services |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Security::SAML | Security Assertion Markup Language protocol |
| Development | Software development tools and platforms |
| Code Repositories | Source code hosting and version control platforms |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Kerberos | Kerberos network authentication protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| Kimsuky | `misp::bcaaad6f-0597-4b89-b69b-84a6be2b7bc3` | misp | This threat actor targets South Korean think tanks, industry, nuclear power operators, and the Ministry of Unification for espionage purposes. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] Moonstone Sleet](https://attack.mitre.org/groups/G1036)<br>*also Storm-1789* | `att&ck::G1036` | att&ck | [Moonstone Sleet](https://attack.mitre.org/groups/G1036) is a North Korean-linked threat actor executing both financially motivated attacks and espionage operations. |
| [[Enterprise] Volt Typhoon](https://attack.mitre.org/groups/G1017)<br>*also BRONZE SILHOUETTE, Vanguard Panda, DEV-0391, UNC3236 and 3 more* | `att&ck::G1017` | att&ck | [Volt Typhoon](https://attack.mitre.org/groups/G1017) is a People's Republic of China (PRC) state-sponsored actor that has been active since at least 2021, primarily targeting critical infrastructure organizations in the US and its… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1589`](https://attack.mitre.org/techniques/T1589) | Gather Victim Identity Information | Reconnaissance | *No rule* | Adversaries may gather information about the victim's identity that can be used during targeting. |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1087`](https://attack.mitre.org/techniques/T1087) | Account Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of valid accounts, usernames, or email addresses on a system or within a compromised environment. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Gather User Information
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Gather User<br>Information"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr4{{"Azure - Gather Role<br>Information"}}
        thr12{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr13{{"Azure - Gather Victim Data"}}
        thr30{{"Azure - Gather Application<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr32{{"Spearphishing Link"}}
        thr33{{"Spearphishing Attachment"}}
        thr34{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr36{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr35{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr9{{"Azure - App registration<br>persistence"}}
        thr10{{"Azure - Key Vault<br>persistence"}}
        thr11{{"Azure - External Entity<br>Access"}}
        thr27{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr28{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr14{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr5{{"Azure - Elevated Access<br>Toggle"}}
        thr8{{"Azure - Principal<br>Impersonation"}}
        thr20{{"Cloud IAM role assumption"}}
        thr21{{"Azure AD Connect abuse"}}
        thr29{{"Azure app registration -<br>privilege escalation"}}
    end
    subgraph lane7["Execution"]
        thr6{{"Azure DevOps pipelines"}}
        thr19{{"Code execution via custom<br>script extensions in Azure"}}
        thr22{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr7{{"Azure - Valid Credentials"}}
        thr16{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr17{{"MFA Bypass Techniques"}}
        thr23{{"Ghost logins attempts"}}
        thr37{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr15{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr18{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr31{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr24{{"Azure - Hijack Entra ID<br>Applications"}}
        thr26{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr2{{"Azure - Backup Delete"}}
    end
    thr25{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr6 -.->|"enabled"| thr1
    thr6 -.->|"enabled"| thr7
    thr6 -.->|"enabled"| thr8
    thr1 -->|"precedes"| thr5
    thr7 -->|"precedes"| thr5
    thr5 -->|"precedes"| thr9
    thr5 -->|"precedes"| thr10
    thr11 -.->|"enabled"| thr1
    thr11 -.->|"enabled"| thr12
    thr11 -.->|"enabled"| thr5
    thr11 -.->|"enabled"| thr13
    thr11 ==>|"implemented"| thr7
    thr11 ==>|"implemented"| thr13
    thr11 <-.->|"synergize"| thr14
    thr11 <-.->|"synergize"| thr15
    thr16 -->|"precedes"| thr3
    thr15 -->|"precedes"| thr3
    thr17 ==>|"implemented"| thr16
    thr4 -->|"precedes"| thr18
    thr4 -->|"precedes"| thr19
    thr4 -->|"precedes"| thr20
    thr19 -.->|"enabled"| thr4
    thr19 -.->|"enabled"| thr7
    thr7 -->|"precedes"| thr18
    thr7 -->|"precedes"| thr16
    thr7 -->|"precedes"| thr21
    thr7 -->|"precedes"| thr9
    thr7 -->|"precedes"| thr22
    thr7 -->|"precedes"| thr23
    thr7 -->|"precedes"| thr24
    thr7 -->|"precedes"| thr14
    thr7 -->|"precedes"| thr25
    thr7 -->|"precedes"| thr26
    thr7 -->|"precedes"| thr27
    thr7 -->|"precedes"| thr28
    thr21 -.->|"enabled"| thr7
    thr29 -->|"precedes"| thr9
    thr29 -.->|"enabled"| thr8
    thr29 -.->|"enabled"| thr7
    thr29 -.->|"enabled"| thr30
    thr8 -->|"precedes"| thr7
    thr8 -->|"precedes"| thr30
    thr17 ==>|"implemented"| thr23
    thr30 -.->|"enabled"| thr4
    thr30 -.->|"enabled"| thr12
    thr31 -.->|"enabled"| thr30
    thr32 -->|"precedes"| thr12
    thr33 -->|"precedes"| thr12
    thr13 -->|"precedes"| thr33
    thr13 -->|"precedes"| thr32
    thr34 -->|"precedes"| thr1
    thr35 -->|"precedes"| thr1
    thr36 -->|"precedes"| thr1
    thr33 ==>|"implemented"| thr34
    thr35 -->|"precedes"| thr32
    thr35 -->|"precedes"| thr33
    thr35 -->|"precedes"| thr37
    thr17 ==>|"implemented"| thr37
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37 threat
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
    style lane11 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Spearphishing with an attachment extension .rdp](spearphishing-with-an-attachment-extension-rdp.md) | sequence | An adversary may obtain information about a User within Azure AD. Details may include email addresses, first/last names, job information, addresses, and assigned roles. |
| `succeeds` | [Social engineering without attachment or URL](social-engineering-without-attachment-or-url.md) | sequence | An adversary may obtain information about a User within Azure AD. Details may include email addresses, first/last names, job information, addresses, and assigned roles. |
| `succeeds` | [Social engineering attack using Microsoft Teams](social-engineering-attack-using-microsoft-teams.md) | sequence | An adversary may obtain information about a User within Azure AD. Details may include email addresses, first/last names, job information, addresses, and assigned roles. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/Reconnaissance/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/Reconnaissance/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2900d389-3098-49d3-8166-5b2612d03576` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-08-12` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
