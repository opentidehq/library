[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Steal Service Principal Certificate

*Threat vector · `threat::1.1` · version 1 · modified 2025-09-26 · TLP:CLEAR*

The following threat vector involves adversaries targeting certificates used by 
Azure service principals (especially in Automation Accounts using `RunAs` accounts) 
to gain unauthorized access. 

### Example Attack Scenario

An attacker gains access to an Azure Automation Account that uses a RunAs account 
for automation workflows. By editing or creating a new Runbook in the compromised 
Automation Account, the adversary modifies the runbook to extract and display the 
private certificate associated with the Service Principal. Once the runbook is executed, 
the certificate is exposed, often as plain text in output logs or variables. The 
attacker then downloads or copies this certificate file for later use.

### Attack Goals and Impact

The attacker’s main goal is to obtain a valid authentication method for the targeted 
service principal by stealing its certificate. With the certificate and its private 
key, the attacker can:
- Authenticate as the service principal to Azure AD and access resources the principal 
is authorized to access.
- Perform privilege escalation or lateral movement by leveraging the service principal's 
permissions, possibly affecting critical resources or sensitive operations.
- Maintain persistence and evade detection since service principal authentication 
is a common and legitimate operational pattern in cloud automation.

### Attack Flow and Methodology

1. Attacker identifies runbooks and determines which ones use `RunAs` authentication.
2. Adversary writes or edits a runbook to programmatically extract the `RunAs` certificate 
from its local storage or configuration.
3. Attacker executes the runbook, which outputs or transmits the certificate (sometimes 
via logging or storage).
4. The adversary captures and exfiltrates the certificate and private key material, 
either through Azure portal log downloads, storage account access, or interactive 
session output.
5. With the certificate, the attacker can authenticate to Azure as the service principal, 
perform malicious operations, and potentially move laterally or escalate privileges, 
depending on the permissions assigned to the compromised principal.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Azure, Azure::Security::Entra ID, Entra ID, Kerberos |
| Actors | APT29 |
| ATT&CK | [`T1649`](https://attack.mitre.org/techniques/T1649) Steal or Forge Authentication Certificates<br>[`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must gain initial access (often via compromised credentials
or over-permissive access control) to an Azure Automation Account 
utilizing a `RunAs` (service principal) account.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Persistence with Azure<br>Automanage Machine<br>Configuration +2"])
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
| Impact | Data Breach<br>Identity Theft<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Kerberos | Kerberos network authentication protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1649`](https://attack.mitre.org/techniques/T1649) | Steal or Forge Authentication Certificates | Credential Access | *No rule* | Adversaries may steal or forge certificates used for authentication to access remote systems or resources. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Steal Service Principal Certificate
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Role<br>Information"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr23{{"Azure - Gather Application<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr25{{"Spearphishing Link"}}
        thr26{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr13{{"Azure - App registration<br>persistence"}}
        thr20{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr17{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr7{{"Azure - Principal<br>Impersonation"}}
        thr10{{"Cloud IAM role assumption"}}
        thr12{{"Azure AD Connect abuse"}}
        thr22{{"Azure app registration -<br>privilege escalation"}}
    end
    subgraph lane6["Execution"]
        thr5{{"Code execution via custom<br>script extensions in Azure"}}
        thr14{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr1{{"Azure - Steal Service<br>Principal Certificate"}}
        thr4{{"Azure - Valid Credentials"}}
        thr11{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"Ghost logins attempts"}}
        thr21{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr9{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr24{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr27{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr16{{"Azure - Hijack Entra ID<br>Applications"}}
        thr19{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr18{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    thr4 -->|"precedes"| thr1
    thr1 -->|"precedes"| thr5
    thr1 -->|"precedes"| thr6
    thr1 -.->|"enabled"| thr7
    thr1 -.->|"enabled"| thr8
    thr1 -.->|"enabled"| thr9
    thr2 -->|"precedes"| thr9
    thr2 -->|"precedes"| thr5
    thr2 -->|"precedes"| thr10
    thr5 -.->|"enabled"| thr2
    thr5 -.->|"enabled"| thr4
    thr4 -->|"precedes"| thr9
    thr4 -->|"precedes"| thr11
    thr4 -->|"precedes"| thr12
    thr4 -->|"precedes"| thr13
    thr4 -->|"precedes"| thr14
    thr4 -->|"precedes"| thr15
    thr4 -->|"precedes"| thr16
    thr4 -->|"precedes"| thr17
    thr4 -->|"precedes"| thr18
    thr4 -->|"precedes"| thr19
    thr4 -->|"precedes"| thr20
    thr4 -->|"precedes"| thr6
    thr21 ==>|"implemented"| thr11
    thr12 -.->|"enabled"| thr4
    thr22 -->|"precedes"| thr13
    thr22 -.->|"enabled"| thr7
    thr22 -.->|"enabled"| thr4
    thr22 -.->|"enabled"| thr23
    thr7 -->|"precedes"| thr4
    thr7 -->|"precedes"| thr23
    thr21 ==>|"implemented"| thr15
    thr23 -.->|"enabled"| thr2
    thr23 -.->|"enabled"| thr8
    thr24 -.->|"enabled"| thr23
    thr25 -->|"precedes"| thr8
    thr26 -->|"precedes"| thr8
    thr11 -->|"precedes"| thr3
    thr27 -->|"precedes"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27 threat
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
| `succeeds` | [Azure - Gather Role Information](azure-gather-role-information.md) | sequence | Adversaries need to identify privileged accounts and misconfigured role assignments that can be exploited for privilege escalation. |
| `succeeds` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | sequence | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `succeeds` | [Azure - Valid Credentials](azure-valid-credentials.md) | sequence | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `precedes` | [Code execution via custom script extensions in Azure](code-execution-via-custom-script-extensions-in-azure.md) | sequence | Adversaries must have an Azure role that grants the ability to write or deploy custom script extensions on virtual machines. |
| `precedes` | [Persistence with Azure Automanage Machine Configuration](persistence-with-azure-automanage-machine-configuration.md) | sequence | The adversary needs the owner access role on the targeted Azure subscription to apply the Azure Policy and grant permissions for the system-managed identities. |
| `enabled` | [Azure - Principal Impersonation](azure-principal-impersonation.md) | support | Adversaries gains access via phishing, credential stuffing, or exploiting misconfigurations allowing access to an account with application management permissions or to a pipeline that exposes service principal credentials. |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |
| `enabled` | [Addition of credentials to OAuth applications and service principals](addition-of-credentials-to-oauth-applications-and-service-principals.md) | support | Adversaries need to have gained a sufficient foothold in the on-premises environment before starting to modify Azure Active Directory. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT602/AZT602-1/](https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT602/AZT602-1/) |
| Public | 2 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/CredentialAccess/](https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/CredentialAccess/) |
| Public | 3 | [https://www.semperis.com/blog/exploiting-certificate-based-authentication-in-entra-id/](https://www.semperis.com/blog/exploiting-certificate-based-authentication-in-entra-id/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b6543cff-2e86-4fe6-afb7-6d3595188190` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2025-09-25` |
| Modified | `2025-09-26` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
