[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Service Principal Secret Reveal

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-19 · TLP:CLEAR*

The following threat vector involves an adversary revealing a service principal's 
secret (a credential) in plain text, which can then be used for unauthorized access 
and further attacks.

### Example Attack Scenario

An adversary targets an Azure Function App that uses a service principal for authentication. 
The attacker exploits the Function App by manipulating its application logic to 
reveal the service principal's secret in plain text. This secret, which acts like 
a password, provides direct authentication access as the service principal identity, 
enabling the attacker to escalate privileges or move laterally within the Azure environment.

### Attack Goals and Impact

The primary goal of the "Service Principal Secret Reveal" attack is to gain unauthorized 
access to service principal credentials. With these credentials, the attacker can:

- Authenticate as the service principal identity.
- Access resources and perform actions permitted to the service principal.
- Potentially escalate privileges by abusing the service principal's permission scope.
- Maintain persistence in the environment by leveraging the stolen secret.
- Move laterally across Azure resources to further compromise the target environment.

### Attack Flow and Methodology

1. **Identify Target Service Principal**: The attacker discovers that the Function 
App uses a service principal for authentication.
2. **Manipulate Function App Logic**: The attacker modifies the Function App's code 
or configuration to extract and reveal the service principal's secret in plain text.
3. **Secret Disclosure**: The service principal secret is exposed and accessible 
to the attacker.
4. **Credential Use**: The attacker uses the secret to authenticate as the service 
principal identity.
5. **Privilege Escalation and Lateral Movement**: Using the service principal's 
permissions, the attacker can escalate privileges and move laterally across Azure resources.
6. **Persistence and Further Exploitation**: The attacker may maintain persistent 
access, harvest additional credentials, or exfiltrate sensitive data.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Entra ID, Application Layer::HTTP, Serverless |
| ATT&CK | [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1526`](https://attack.mitre.org/techniques/T1526) Cloud Service Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must gain access to the Azure environment or function app through phishing, 
compromised credentials, misconfigurations, or vulnerability exploitation.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound<br>+3"])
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
        kc11(["Privilege Escalation<br>Azure - Principal<br>Impersonation +3"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN +1"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc12,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1526`](https://attack.mitre.org/techniques/T1526) | Cloud Service Discovery | Discovery | *No rule* | An adversary may attempt to enumerate the cloud services running on a system after gaining access. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Service Principal Secret Reveal
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr3{{"Azure - Gather Victim Data"}}
        thr4{{"Azure - Gather Application<br>Information"}}
        thr11{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr9{{"Spearphishing Link"}}
        thr10{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Azure - App registration<br>persistence"}}
        thr24{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr25{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr21{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr5{{"Azure - Principal<br>Impersonation"}}
        thr7{{"Azure app registration -<br>privilege escalation"}}
        thr15{{"Cloud IAM role assumption"}}
        thr17{{"Azure AD Connect abuse"}}
    end
    subgraph lane6["Execution"]
        thr14{{"Code execution via custom<br>script extensions in Azure"}}
        thr18{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr1{{"Azure - Service Principal<br>Secret Reveal"}}
        thr8{{"Azure - Valid Credentials"}}
        thr16{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr19{{"Ghost logins attempts"}}
        thr26{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr12{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr13{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
    end
    subgraph lane9["Collection"]
        thr20{{"Azure - Hijack Entra ID<br>Applications"}}
        thr23{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr22{{"MS 365 admin compromised<br>account"}}
    thr1 -.->|"enabled"| thr2
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr5
    thr6 -.->|"enabled"| thr1
    thr7 -.->|"enabled"| thr1
    thr1 ==>|"implemented"| thr8
    thr9 -->|"precedes"| thr2
    thr10 -->|"precedes"| thr2
    thr3 -->|"precedes"| thr10
    thr3 -->|"precedes"| thr9
    thr4 -.->|"enabled"| thr11
    thr4 -.->|"enabled"| thr2
    thr12 -.->|"enabled"| thr4
    thr7 -.->|"enabled"| thr4
    thr11 -->|"precedes"| thr13
    thr11 -->|"precedes"| thr14
    thr11 -->|"precedes"| thr15
    thr14 -.->|"enabled"| thr11
    thr14 -.->|"enabled"| thr8
    thr8 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr16
    thr8 -->|"precedes"| thr17
    thr8 -->|"precedes"| thr6
    thr8 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr19
    thr8 -->|"precedes"| thr20
    thr8 -->|"precedes"| thr21
    thr8 -->|"precedes"| thr22
    thr8 -->|"precedes"| thr23
    thr8 -->|"precedes"| thr24
    thr8 -->|"precedes"| thr25
    thr26 ==>|"implemented"| thr16
    thr17 -.->|"enabled"| thr8
    thr7 -->|"precedes"| thr6
    thr7 -.->|"enabled"| thr5
    thr7 -.->|"enabled"| thr8
    thr5 -->|"precedes"| thr8
    thr5 -->|"precedes"| thr4
    thr26 ==>|"implemented"| thr19
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26 threat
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
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |
| `enabling` | [Azure - App registration persistence](azure-app-registration-persistence.md) | support | Adversaries need access to an identity (user account or service principal) with sufficient permissions to create, modify, or assign roles to app registrations or service principals. |
| `enabled` | [Azure - Gather Victim Data](azure-gather-victim-data.md) | support | An adversary successfully compromises a user's Azure Active Directory account credentials or session token through phishing, credential theft, or token theft. |
| `enabled` | [Azure - Gather Application Information](azure-gather-application-information.md) | support | Adversaries obtain minimal access (often as a standard user or via an external account) in the target Azure AD tenant, then utilizes API endpoints and tools, such as Azure CLI, PowerShell modules (e.g., MSOnline, Microsoft.Graph), or custom scripts, to list all registered applications. |
| `enabled` | [Azure - Principal Impersonation](azure-principal-impersonation.md) | support | Adversaries gains access via phishing, credential stuffing, or exploiting misconfigurations allowing access to an account with application management permissions or to a pipeline that exposes service principal credentials. |
| `enabling` | [Azure app registration - privilege escalation](azure-app-registration-privilege-escalation.md) | support | Adversaries need access to an identity (user account or service principal) with sufficient permissions to create, modify, or assign roles to app registrations or service principals. |
| `implemented` | [Azure - Valid Credentials](azure-valid-credentials.md) | atomicity | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/CredentialAccess/](https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/CredentialAccess/) |
| Public | 2 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT603/AZT603-1/](https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT603/AZT603-1/) |
| Public | 3 | [https://misp-galaxy.org/atrm/](https://misp-galaxy.org/atrm/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `c4edae81-5790-4b9c-88b7-d11d6985b1a4` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-18` |
| Modified | `2025-09-19` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
