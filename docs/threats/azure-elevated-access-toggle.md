[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Elevated Access Toggle

*Threat vector · `threat::1.1` · version 2 · modified 2025-09-04 · TLP:CLEAR*

## Example Attack Scenario

Once inside, the attacker enables the **"Access management for Azure resources"** 
toggle in Entra ID properties. This action assigns the attacker the *User Access 
Administrator* role at the **root scope**, granting them permission to manage RBAC 
(Role-Based Access Control) assignments for every subscription and management group 
in the tenant. The attacker uses these elevated rights to create a new user and 
assigns it the *Owner* role at root, establishing durable persistence and full-control 
access throughout Azure resources.

## Attack Goals and Impact

The primary goal for adversaries is to escalate their privileges from Azure AD into 
all Azure subscriptions within the tenant. Impact includes:
- **Total control:** Complete administration of every Azure resource, service, management 
group, and subscription—akin to “God-mode” access.
- **Persistence:** Ability to create backdoor accounts or roles that will survive 
remediation attempts if defenders only remove the initially compromised account.
- **Disruption or exfiltration:** Attackers can shut down services, delete resources, 
steal sensitive data, or create new destructive attack paths.

## Attack Flow and Methodology

1. **Elevated Access Activation**
  - In the Entra ID portal, the adversary enables “Access management for Azure resources.” 
  This assigns the User Access Administrator role to their account at the Azure 
  *root scope* (`/`), above all subscriptions and management groups.
2. **Privilege Escalation and Persistence**
  - With root scope RBAC control, the attacker can grant themselves (or secondary 
  shadow accounts) *Owner* or similarly privileged roles across any and all Azure resources.
3. **Attack Expansion**
  - The attacker now has unrestricted access to create, modify, or delete resources 
  (VMs, networks, storage, etc.), read sensitive data, and assign permissions to 
  malicious applications for further exploitation.
  - May use automation (PowerShell, Azure CLI) for rapid propagation.
4. **Detection Evasion**
  - The activity of toggling Elevated Access is logged in the Directory Activity 
  log (AuditLogs), but is not always integrated with standard subscription or management 
  group logs, making it harder to detect through routine monitoring.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Azure::Compute::Virtual Machines |
| Actors | Scattered Spider, LAPSUS, APT29 |
| ATT&CK | [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1098.003`](https://attack.mitre.org/techniques/T1098/003) Account Manipulation: Additional Cloud Roles<br>[`T1548.005`](https://attack.mitre.org/techniques/T1548/005) Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries successfully compromise a Global Administrator account in
Entra ID (Azure AD), either via phishing, credential theft, or session hijacking.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Resource<br>Data +5"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - External Entity<br>Access +4"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>this threat"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc4,kc6,kc8,kc12,kc13,kc14,kc15,kc17 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Information Disclosure<br>Modify configuration | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Scattered Spider | `misp::3b238f3a-c67a-4a9e-b474-dc3897e00129` | misp | Scattered Spider, a highly active hacking group, has made headlines by targeting more than 130 organizations, with the number of victims steadily increasing. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098.003`](https://attack.mitre.org/techniques/T1098/003) | Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation | *No rule* | An adversary may add additional roles or permissions to an adversary-controlled cloud account to maintain persistent access to a tenant. |
| [`T1548.005`](https://attack.mitre.org/techniques/T1548/005) | Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access | Privilege Escalation | *No rule* | Adversaries may abuse permission configurations that allow them to gain temporarily elevated access to cloud resources. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Elevated Access Toggle
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr4{{"Azure - Gather Role<br>Information"}}
        thr5{{"Azure - Gather User<br>Information"}}
        thr7{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr8{{"Azure - Gather Victim Data"}}
        thr28{{"Azure - Gather Application<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr30{{"Spearphishing Link"}}
        thr31{{"Spearphishing Attachment"}}
        thr32{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr34{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr33{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr6{{"Azure - External Entity<br>Access"}}
        thr18{{"Azure - App registration<br>persistence"}}
        thr24{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr25{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr36{{"Azure - Key Vault<br>persistence"}}
    end
    subgraph lane5["Command & Control"]
        thr10{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr1{{"Azure - Elevated Access<br>Toggle"}}
        thr16{{"Cloud IAM role assumption"}}
        thr17{{"Azure AD Connect abuse"}}
        thr26{{"Azure app registration -<br>privilege escalation"}}
        thr27{{"Azure - Principal<br>Impersonation"}}
    end
    subgraph lane7["Execution"]
        thr15{{"Code execution via custom<br>script extensions in Azure"}}
        thr19{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr9{{"Azure - Valid Credentials"}}
        thr12{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr13{{"MFA Bypass Techniques"}}
        thr20{{"Ghost logins attempts"}}
        thr35{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr11{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr14{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr29{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr21{{"Azure - Hijack Entra ID<br>Applications"}}
        thr23{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr2{{"Azure - Backup Delete"}}
    end
    thr22{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr6 -.->|"enabled"| thr1
    thr6 -.->|"enabled"| thr7
    thr6 -.->|"enabled"| thr8
    thr6 -.->|"enabled"| thr5
    thr6 ==>|"implemented"| thr9
    thr6 ==>|"implemented"| thr8
    thr6 <-.->|"synergize"| thr10
    thr6 <-.->|"synergize"| thr11
    thr12 -->|"precedes"| thr3
    thr11 -->|"precedes"| thr3
    thr13 ==>|"implemented"| thr12
    thr4 -->|"precedes"| thr14
    thr4 -->|"precedes"| thr15
    thr4 -->|"precedes"| thr16
    thr15 -.->|"enabled"| thr4
    thr15 -.->|"enabled"| thr9
    thr9 -->|"precedes"| thr14
    thr9 -->|"precedes"| thr12
    thr9 -->|"precedes"| thr17
    thr9 -->|"precedes"| thr18
    thr9 -->|"precedes"| thr19
    thr9 -->|"precedes"| thr20
    thr9 -->|"precedes"| thr21
    thr9 -->|"precedes"| thr10
    thr9 -->|"precedes"| thr22
    thr9 -->|"precedes"| thr23
    thr9 -->|"precedes"| thr24
    thr9 -->|"precedes"| thr25
    thr17 -.->|"enabled"| thr9
    thr26 -->|"precedes"| thr18
    thr26 -.->|"enabled"| thr27
    thr26 -.->|"enabled"| thr9
    thr26 -.->|"enabled"| thr28
    thr27 -->|"precedes"| thr9
    thr27 -->|"precedes"| thr28
    thr13 ==>|"implemented"| thr20
    thr28 -.->|"enabled"| thr4
    thr28 -.->|"enabled"| thr7
    thr29 -.->|"enabled"| thr28
    thr30 -->|"precedes"| thr7
    thr31 -->|"precedes"| thr7
    thr32 -->|"precedes"| thr5
    thr33 -->|"precedes"| thr5
    thr34 -->|"precedes"| thr5
    thr31 ==>|"implemented"| thr32
    thr33 -->|"precedes"| thr30
    thr33 -->|"precedes"| thr31
    thr33 -->|"precedes"| thr35
    thr13 ==>|"implemented"| thr35
    thr8 -->|"precedes"| thr31
    thr8 -->|"precedes"| thr30
    thr5 -->|"precedes"| thr1
    thr9 -->|"precedes"| thr1
    thr1 -->|"precedes"| thr18
    thr1 -->|"precedes"| thr36
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36 threat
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
| `succeeds` | [Azure - Gather User Information](azure-gather-user-information.md) | sequence | Adversaries use publicly accessible endpoints, misconfigured applications, or phishing emails to harvest user names, email addresses, job titles, and group memberships. |
| `succeeds` | [Azure - Valid Credentials](azure-valid-credentials.md) | sequence | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `precedes` | [Azure - App registration persistence](azure-app-registration-persistence.md) | sequence | Adversaries need to compromise user or administrator credentials that have permissions to register or modify applications within Microsoft Entra ID. |
| `precedes` | [Azure - Key Vault persistence](azure-key-vault-persistence.md) | sequence | Adversaries must first gain access to an Azure environment, typically through compromised user accounts, service principals, or managed identities. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://permiso.io/blog/azures-apex-permissions-elevate-access-the-logs-security-teams-overlook](https://permiso.io/blog/azures-apex-permissions-elevate-access-the-logs-security-teams-overlook) |
| Public | 2 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/PrivilegeEscalation/AZT402/AZT402/](https://microsoft.github.io/Azure-Threat-Research-Matrix/PrivilegeEscalation/AZT402/AZT402/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `10a89280-d42e-446d-9f8d-840b1218f532` |
| Schema | `threat::1.1` |
| Version | `2` |
| Created | `2025-08-28` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
