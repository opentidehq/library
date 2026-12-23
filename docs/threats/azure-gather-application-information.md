[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Gather Application Information

*Threat vector · `threat::1.0` · version 2 · modified 2025-09-08 · TLP:CLEAR*

This technique involves adversaries collecting data about applications running within Azure, 
especially those registered in Azure Active Directory (Azure AD). The goal is to 
gain insight into application properties, configurations, exposed endpoints, permission 
scopes, and connections, in order to identify potential attack paths or vulnerabilities.

### Example Attack Scenario

An adversary, during an initial reconnaissance campaign, uses publicly accessible 
APIs and Azure Active Directory (AAD) enumeration techniques to gather information 
about applications registered within the target's Azure tenant. By leveraging permissions 
such as `microsoft.directory/applications/*/read`, the attacker can identify applications, 
service principals, their permissions, owners, secrets, and roles. For instance, 
an attacker using a compromised regular user account attempts to list all AAD applications 
and their configurations. They extract details on app registration, API permissions, 
and whether any apps have high privilege assignments, such as access to sensitive 
data or elevated directory permissions. This information is used to map potential 
targets for privilege escalation or lateral movement.

### Attack Goals and Impact

- **Goals:**
  - Identify high-value applications and their associated service principals.
  - Determine application permissions and trust relationships within AAD.
  - Uncover misconfigurations, excessive privileges, or applications with weak security 
  controls.
  - Establish a list of applications for further exploitation, such as app impersonation, 
  secret harvesting, or abuse of delegated permissions.

- **Impact:**
  - Facilitates subsequent privilege escalation or lateral attacks if vulnerable 
  apps/service principals are identified.
  - May allow attackers to target apps for unauthorized access to sensitive information 
  or execution of high-impact operations.
  - Lays the groundwork for consent phishing attacks or abuse of poorly secured 
  app registrations.
  - Increases the risk of data exposure, unauthorized resource manipulation, and 
  tenant-wide compromises if attackers pivot successfully.

### Attack Flow and Methodology

1. **Data Gathering:**
  - Executes read operations using permissions like `microsoft.directory/applications/*/read` 
  to pull application names, identifiers, associated owners, API permissions, and 
  role assignments.
  - Enumerates app secrets/certificates and checks for possible excessive API scopes, 
  such as Application.ReadWrite.All or RoleManagement.ReadWrite.Directory.

2. **Analysis of Privilege Assignments:**
  - Evaluates permissions and assignments to locate applications with elevated 
  rights or direct access to critical resources.
  - Identifies owners who may be targeted for account compromise or further social 
  engineering.

3. **Planning Further Attacks:**
  - Maps application interrelationships and privilege chains to design next-phase 
  attacks, such as credential theft, application takeover, or phishing consent requests.
  - Assesses whether any applications are misconfigured, exposing endpoints or 
  secrets unintentionally.

4. **Use of Discovered Data:**
  - Uses harvested application data to target privilege escalation (e.g., adding 
  new credentials to an app as seen in advanced API permission abuse scenarios).
  - May initiate attacks such as impersonation using app secrets or deploying malicious 
  applications with elevated permissions.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, Microsoft::Microsoft 365, AWS::Storage, Entra ID, Application Layer::HTTP |
| Actors | Volt Typhoon, Kimsuky, Sandworm, [Enterprise] Star Blizzard |
| ATT&CK | [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1110`](https://attack.mitre.org/techniques/T1110) Brute Force<br>[`T1555`](https://attack.mitre.org/techniques/T1555) Credentials from Password Stores |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries obtain minimal access (often as a standard user or via an external account) 
in the target Azure AD tenant, then utilizes API endpoints and tools, such as Azure CLI, 
PowerShell modules (e.g., MSOnline, Microsoft.Graph), or custom scripts, to list 
all registered applications.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - Policy with<br>DeployIfNotExists<br>definition +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure app registration -<br>privilege escalation +3"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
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
    class kc1 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc1 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3,kc6,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Tampering<br>Spoofing | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Volt Typhoon | `misp::f02679fa-5e85-4050-8eb5-c2677d93306f` | misp | [Microsoft] Volt Typhoon, a state-sponsored actor based in China that typically focuses on espionage and information gathering. |
| Kimsuky | `misp::bcaaad6f-0597-4b89-b69b-84a6be2b7bc3` | misp | This threat actor targets South Korean think tanks, industry, nuclear power operators, and the Ministry of Unification for espionage purposes. |
| Sandworm | `misp::f512de42-f76b-40d2-9923-59e7dbdfec35` | misp | This threat actor targets industrial control systems, using a tool called Black Energy, associated with electricity and power generation for espionage, denial of service, and data destruction purposes. |
| [[Enterprise] Star Blizzard](https://attack.mitre.org/groups/G1033)<br>*also SEABORGIUM, Callisto Group, TA446, COLDRIVER* | `att&ck::G1033` | att&ck | [Star Blizzard](https://attack.mitre.org/groups/G1033) is a cyber espionage and influence group originating in Russia that has been active since at least 2019. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1110`](https://attack.mitre.org/techniques/T1110) | Brute Force | Credential Access | *No rule* | Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. |
| [`T1555`](https://attack.mitre.org/techniques/T1555) | Credentials from Password Stores | Credential Access | *No rule* | Adversaries may search for common password storage locations to obtain user credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Gather Application Information
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Gather Application<br>Information"}}
        thr6{{"Azure - Gather Resource<br>Data"}}
        thr7{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr12{{"Azure - Gather Victim Data"}}
        thr25{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr28{{"Spearphishing Link"}}
        thr29{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr5{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr9{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr13{{"Azure - App registration<br>persistence"}}
        thr23{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr20{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr2{{"Azure app registration -<br>privilege escalation"}}
        thr3{{"Azure - Principal<br>Impersonation"}}
        thr16{{"Azure AD Connect abuse"}}
        thr26{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr8{{"Code execution via custom<br>script extensions in Azure"}}
        thr17{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr4{{"Azure - Valid Credentials"}}
        thr11{{"Azure - Service Principal<br>Secret Reveal"}}
        thr15{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr18{{"Ghost logins attempts"}}
        thr24{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr14{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr30{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr19{{"Azure - Hijack Entra ID<br>Applications"}}
        thr22{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr10{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr21{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr5 -.->|"enabled"| thr1
    thr5 -.->|"enabled"| thr6
    thr5 -.->|"enabled"| thr7
    thr5 -->|"precedes"| thr4
    thr5 -->|"precedes"| thr8
    thr5 -->|"precedes"| thr9
    thr5 -->|"precedes"| thr10
    thr3 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr4
    thr11 -.->|"enabled"| thr1
    thr11 -.->|"enabled"| thr7
    thr11 -.->|"enabled"| thr12
    thr11 -.->|"enabled"| thr3
    thr13 -.->|"enabled"| thr11
    thr2 -.->|"enabled"| thr11
    thr11 ==>|"implemented"| thr4
    thr4 -->|"precedes"| thr14
    thr4 -->|"precedes"| thr15
    thr4 -->|"precedes"| thr16
    thr4 -->|"precedes"| thr13
    thr4 -->|"precedes"| thr17
    thr4 -->|"precedes"| thr18
    thr4 -->|"precedes"| thr19
    thr4 -->|"precedes"| thr20
    thr4 -->|"precedes"| thr21
    thr4 -->|"precedes"| thr22
    thr4 -->|"precedes"| thr23
    thr4 -->|"precedes"| thr9
    thr24 ==>|"implemented"| thr15
    thr16 -.->|"enabled"| thr4
    thr2 -->|"precedes"| thr13
    thr24 ==>|"implemented"| thr18
    thr8 -.->|"enabled"| thr25
    thr8 -.->|"enabled"| thr4
    thr25 -->|"precedes"| thr14
    thr25 -->|"precedes"| thr8
    thr25 -->|"precedes"| thr26
    thr15 -->|"precedes"| thr6
    thr27 -->|"precedes"| thr6
    thr28 -->|"precedes"| thr7
    thr29 -->|"precedes"| thr7
    thr12 -->|"precedes"| thr29
    thr12 -->|"precedes"| thr28
    thr1 -.->|"enabled"| thr25
    thr1 -.->|"enabled"| thr7
    thr30 -.->|"enabled"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30 threat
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

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `enabled` | [Azure - Gather Role Information](azure-gather-role-information.md) | support | Adversaries need to identify privileged accounts and misconfigured role assignments that can be exploited for privilege escalation. |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |
| `enabling` | [Externally controlled Azure credentials added to an Enterprise app or its SPN](externally-controlled-azure-credentials-added-to-an-enterprise-app-or-its-spn.md) | support | A threat actor needs to control highly privileged Azure credentials in order to be able to assign Azure credentials to an Azure Enterprise app or it's service principal. |
| `enabling` | [Azure app registration - privilege escalation](azure-app-registration-privilege-escalation.md) | support | Adversaries need access to an identity (user account or service principal) with sufficient permissions to create, modify, or assign roles to app registrations or service principals. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT105/AZT105/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT105/AZT105/) |
| Public | 2 | [https://docs.microsoft.com/en-us/graph/migrate-azure-ad-graph-configure-permissions](https://docs.microsoft.com/en-us/graph/migrate-azure-ad-graph-configure-permissions) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `fe6827f2-efb4-43b3-9ca3-b7d417111b32` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-08-18` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
