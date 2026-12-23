[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - External Entity Access

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-22 · TLP:CLEAR*

The following threat vector refers to a set of persistence techniques where an adversary 
configures a target Azure tenant to be managed or accessed by external entities, 
such as another tenant, external users, or identity providers. This section provides 
in-depth coverage of this threat vector according to the Azure Threat Research Matrix, 
addressing scenario, goals, impact, and methodology.

### Example Attack Scenario

An attacker gains Global Administrator privileges in a compromised tenant and uses Azure 
Lighthouse to register an external, attacker-controlled tenant as a delegated administrator. 
This allows the attacker to manage resources and maintain persistence even if their 
initial account is detected and removed. Alternatively, the attacker might use Microsoft 
Partner Delegated Administrative Privileges, transfer a subscription (“subscription hijack”), 
or add a new federated domain or identity provider, creating hidden backdoors for 
future access.

- For example, after compromising credentials, an attacker uses Microsoft Graph 
API to modify tenant settings and register their own tenant as a manager via Azure Lighthouse.
- The administrator in the compromised tenant is unaware as delegated permissions 
silently persist, giving the attacker full control over resources and users.
- Even after password resets or removal of individual malicious accounts, the external 
entity persists via configuration and cannot be easily detected without deep audit 
review of resource assignments and domain trusts.

### Attack Goals and Impact

The main goal is to establish persistence inside the target Azure environment through 
external entity control.

- Maintain long-term, resilient access to cloud resources, regardless of changes 
in local credentials or account clean-ups.
- Allow management of resources remotely from attacker-controlled tenants.
- Facilitate lateral movement, data exfiltration, or further privilege escalation 
by leveraging cross-tenant capabilities and hidden delegated privileges.

The impact may include:

- Full compromise of cloud assets and data.
- Unnoticed attacker presence persisting through routine security hygiene (such as credential revocation).
- Increased difficulty for defenders to detect or remove persistent access mechanisms.

### Attack Flow and Methodology

The typical attack flow involves several steps:

1. Privilege abuse: The attacker uses available tools (including Microsoft Graph 
API, PowerShell modules, or Azure Portal) to grant management rights or delegated 
access to an external entity (such as Azure Lighthouse, Microsoft Partner delegation, 
or domain trust modification).
2. Configuration: The attacker registers their external tenant, sets up delegated 
access, or modifies domain trust/federation settings to establish a persistent link.
3. Stealthy persistence: Even if initial access accounts/credentials are remediated, 
the external entity retains management capabilities—allowing the attacker to create 
new accounts, manage resources, or harvest sensitive data.
4. Maintenance: The attacker periodically refreshes delegated permissions, adds 
new external users/entities, or modifies trust relationships as needed to maintain 
access and evade detection.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Azure, Azure::Security::Entra ID, Windows, AWS::Storage, Entra ID, Azure::Compute::Virtual Machines, Application Layer::HTTP |
| Actors | Scattered Spider, APT29 |
| ATT&CK | [`T1133`](https://attack.mitre.org/techniques/T1133) External Remote Services<br>[`T1484.002`](https://attack.mitre.org/techniques/T1484/002) Domain or Tenant Policy Modification: Trust Modification<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries gains administrative access (e.g., via phishing, credential theft,
or exploiting vulnerabilities).

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Information Disclosure<br>Modify configuration | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Windows | Microsoft Windows operating systems (all versions) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Scattered Spider | `misp::3b238f3a-c67a-4a9e-b474-dc3897e00129` | misp | Scattered Spider, a highly active hacking group, has made headlines by targeting more than 130 organizations, with the number of victims steadily increasing. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1133`](https://attack.mitre.org/techniques/T1133) | External Remote Services | Initial Access, Persistence | *No rule* | Adversaries may leverage external-facing remote services to initially access and/or persist within a network. |
| [`T1484.002`](https://attack.mitre.org/techniques/T1484/002) | Domain or Tenant Policy Modification: Trust Modification | Privilege Escalation, Defense Impairment | *No rule* | Adversaries may add new domain trusts, modify the properties of existing domain trusts, or otherwise change the configuration of trust relationships between domains and tenants to evade defenses and/or elevate privileges.Trust details… |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - External Entity Access
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr4{{"Azure - Gather Victim Data"}}
        thr5{{"Azure - Gather User<br>Information"}}
        thr30{{"Azure - Gather Application<br>Information"}}
        thr31{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr9{{"Spearphishing Link"}}
        thr10{{"Spearphishing Attachment"}}
        thr13{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr15{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr14{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr1{{"Azure - External Entity<br>Access"}}
        thr11{{"Azure - App registration<br>persistence"}}
        thr12{{"Azure - Key Vault<br>persistence"}}
        thr26{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr27{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr7{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr3{{"Azure - Elevated Access<br>Toggle"}}
        thr20{{"Azure AD Connect abuse"}}
        thr28{{"Azure app registration -<br>privilege escalation"}}
        thr29{{"Azure - Principal<br>Impersonation"}}
        thr34{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr21{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr33{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr6{{"Azure - Valid Credentials"}}
        thr16{{"SIM-card swapping"}}
        thr17{{"MFA Bypass Techniques"}}
        thr19{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr22{{"Ghost logins attempts"}}
    end
    subgraph lane9["Lateral Movement"]
        thr8{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr18{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr32{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr23{{"Azure - Hijack Entra ID<br>Applications"}}
        thr25{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr24{{"MS 365 admin compromised<br>account"}}
    thr1 -.->|"enabled"| thr2
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr5
    thr1 ==>|"implemented"| thr6
    thr1 ==>|"implemented"| thr4
    thr1 <-.->|"synergize"| thr7
    thr1 <-.->|"synergize"| thr8
    thr9 -->|"precedes"| thr2
    thr10 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr3
    thr6 -->|"precedes"| thr3
    thr3 -->|"precedes"| thr11
    thr3 -->|"precedes"| thr12
    thr13 -->|"precedes"| thr5
    thr14 -->|"precedes"| thr5
    thr15 -->|"precedes"| thr5
    thr10 ==>|"implemented"| thr13
    thr14 -->|"precedes"| thr9
    thr14 -->|"precedes"| thr10
    thr14 -->|"precedes"| thr16
    thr17 ==>|"implemented"| thr16
    thr6 -->|"precedes"| thr18
    thr6 -->|"precedes"| thr19
    thr6 -->|"precedes"| thr20
    thr6 -->|"precedes"| thr11
    thr6 -->|"precedes"| thr21
    thr6 -->|"precedes"| thr22
    thr6 -->|"precedes"| thr23
    thr6 -->|"precedes"| thr7
    thr6 -->|"precedes"| thr24
    thr6 -->|"precedes"| thr25
    thr6 -->|"precedes"| thr26
    thr6 -->|"precedes"| thr27
    thr17 ==>|"implemented"| thr19
    thr20 -.->|"enabled"| thr6
    thr28 -->|"precedes"| thr11
    thr28 -.->|"enabled"| thr29
    thr28 -.->|"enabled"| thr6
    thr28 -.->|"enabled"| thr30
    thr29 -->|"precedes"| thr6
    thr29 -->|"precedes"| thr30
    thr17 ==>|"implemented"| thr22
    thr30 -.->|"enabled"| thr31
    thr30 -.->|"enabled"| thr2
    thr32 -.->|"enabled"| thr30
    thr31 -->|"precedes"| thr18
    thr31 -->|"precedes"| thr33
    thr31 -->|"precedes"| thr34
    thr33 -.->|"enabled"| thr31
    thr33 -.->|"enabled"| thr6
    thr4 -->|"precedes"| thr10
    thr4 -->|"precedes"| thr9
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

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |
| `enabled` | [Azure - Elevated Access Toggle](azure-elevated-access-toggle.md) | support | Adversaries successfully compromise a Global Administrator account in Entra ID (Azure AD), either via phishing, credential theft, or session hijacking. |
| `enabled` | [Azure - Gather Victim Data](azure-gather-victim-data.md) | support | An adversary successfully compromises a user's Azure Active Directory account credentials or session token through phishing, credential theft, or token theft. |
| `implemented` | [Azure - Valid Credentials](azure-valid-credentials.md) | atomicity | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Gather User Information](azure-gather-user-information.md) | support | Adversaries use publicly accessible endpoints, misconfigured applications, or phishing emails to harvest user names, email addresses, job titles, and group memberships. |
| `implemented` | [Azure - Gather Victim Data](azure-gather-victim-data.md) | atomicity | An adversary may access a user's personal data if their account is compromised. This includes data such as email, OneDrive, Teams, etc. |
| `synergize` | [Azure - Lateral movement abusing Cross-Tenant Synchronization](azure-lateral-movement-abusing-cross-tenant-synchronization.md) | support | Attackers must have compromised a tenant and gained elevated privileges. |
| `synergize` | [Azure - Modify federation trust to accept externally signed tokens](azure-modify-federation-trust-to-accept-externally-signed-tokens.md) | support | Attackers need to have gained administrative Azure Active Directory (Azure AD) privileges using compromised credentials. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Persistence/AZT507/AZT507/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Persistence/AZT507/AZT507/) |
| Public | 2 | [https://docs.azure.cn/en-us/entra/architecture/1-secure-access-posture](https://docs.azure.cn/en-us/entra/architecture/1-secure-access-posture) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `31e7f292-8370-4255-861d-edd68ed8b7b0` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-22` |
| Modified | `2025-09-22` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
