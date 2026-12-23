[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Principal Impersonation

*Threat vector · `threat::1.1` · version 2 · modified 2025-09-04 · TLP:CLEAR*

This threat vector in Azure environments is a critical form of privilege escalation, 
where attackers abuse service principals or managed identities to elevate access 
within cloud resources. 

## Example Attack Scenario

A common scenario involves an attacker gaining access to a compromised Azure DevOps 
pipeline, often through stolen credentials or tokens. From there, the attacker exfiltrates 
Service Principal credentials (which act as privileged identities for applications), 
and leverages those credentials to authenticate to the Azure environment. With control 
over a service principal assigned privileged roles (such as Cloud Application Administrator 
or those with Application.ReadWrite.All permissions), the attacker can perform high-impact 
actions, such as adding new federated domains, registering malicious applications, 
or even forging authentication tokens to impersonate any user—potentially those 
with Global Administrator rights.

## Attack Goals and Impact

The primary goals of **Principal Impersonation** attacks include:
- Gaining **persistent, high-level access** to cloud resources and administrative controls.
- Bypassing access controls, enabling attackers to assume **any privileged or sensitive 
identity** within the Azure Active Directory tenant.
- **Exfiltration of data** from storage accounts or databases, creation of new virtual 
machines for malicious purposes, and the registration of attacker-controlled applications 
for ongoing access.
- Achieving **domain-wide impact** by forging authentication tokens or manipulating 
directory federation, ultimately resulting in complete tenant takeover or escalation 
to Global Administrator.

## Attack Flow and Methodology

The flow typically unfolds in these stages:

1. **Credential Theft/Manipulation**: Attacker exfiltrates, creates, or adds credentials 
(secret keys, certificates) to a service principal or managed identity.
2. **Impersonation**: Using the compromised identity, the attacker authenticates 
as the service principal and leverages assigned privileged roles or permissions 
to perform sensitive operations (e.g., managing federated domains, creating backdoor 
accounts, modifying authentication policies).
3. **Privilege Escalation**: Attacker forges tokens or utilizes elevated permissions 
to impersonate higher-privilege users or global administrators, potentially by exploiting 
federated SSO or Azure AD application registration features.
4. **Persistence and Impact**: Additional malicious applications are registered, 
new backdoor credentials are planted, and attacker actions may persist until discovered 
and remediated.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Entra ID, Azure::Compute::Virtual Machines, AWS::Compute::EC2 |
| Actors | APT29 |
| ATT&CK | [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1548`](https://attack.mitre.org/techniques/T1548) Abuse Elevation Control Mechanism |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries gains access via phishing, credential stuffing, or exploiting misconfigurations 
allowing access to an account with application management permissions or to a pipeline 
that exposes service principal credentials.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Application<br>Information +5"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - App registration<br>persistence +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>this threat"])
        kc12(["Execution<br>Azure DevOps pipelines +2"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+6"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc4,kc6,kc8,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1548`](https://attack.mitre.org/techniques/T1548) | Abuse Elevation Control Mechanism | Privilege Escalation | *No rule* | Adversaries may circumvent mechanisms designed to control privilege elevation to gain higher-level permissions. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Principal Impersonation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Azure - Gather Application<br>Information"}}
        thr6{{"Azure - Gather User<br>Information"}}
        thr8{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr9{{"Azure - Gather Victim Data"}}
        thr13{{"Azure - Gather Role<br>Information"}}
        thr14{{"Azure - Gather Resource<br>Data"}}
    end
    subgraph lane2["Delivery"]
        thr29{{"Spearphishing Link"}}
        thr30{{"Spearphishing Attachment"}}
        thr31{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr33{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr32{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr10{{"Azure - App registration<br>persistence"}}
        thr16{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr25{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane5["Command & Control"]
        thr22{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr1{{"Azure - Principal<br>Impersonation"}}
        thr2{{"Azure app registration -<br>privilege escalation"}}
        thr18{{"Azure AD Connect abuse"}}
        thr28{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr5{{"Azure DevOps pipelines"}}
        thr15{{"Code execution via custom<br>script extensions in Azure"}}
        thr19{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr3{{"Azure - Valid Credentials"}}
        thr7{{"Azure - Service Principal<br>Secret Reveal"}}
        thr11{{"Azure - Steal Service<br>Principal Certificate"}}
        thr17{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr20{{"Ghost logins attempts"}}
        thr26{{"MFA Bypass Techniques"}}
        thr34{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr12{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr35{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane10["Collection"]
        thr21{{"Azure - Hijack Entra ID<br>Applications"}}
        thr24{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr23{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr5 -.->|"enabled"| thr1
    thr5 -.->|"enabled"| thr3
    thr5 -.->|"enabled"| thr6
    thr7 -.->|"enabled"| thr1
    thr7 -.->|"enabled"| thr8
    thr7 -.->|"enabled"| thr9
    thr7 -.->|"enabled"| thr4
    thr10 -.->|"enabled"| thr7
    thr2 -.->|"enabled"| thr7
    thr7 ==>|"implemented"| thr3
    thr11 -.->|"enabled"| thr1
    thr11 -.->|"enabled"| thr8
    thr11 -.->|"enabled"| thr12
    thr13 -->|"precedes"| thr11
    thr14 -->|"precedes"| thr11
    thr3 -->|"precedes"| thr11
    thr11 -->|"precedes"| thr15
    thr11 -->|"precedes"| thr16
    thr3 -->|"precedes"| thr12
    thr3 -->|"precedes"| thr17
    thr3 -->|"precedes"| thr18
    thr3 -->|"precedes"| thr10
    thr3 -->|"precedes"| thr19
    thr3 -->|"precedes"| thr20
    thr3 -->|"precedes"| thr21
    thr3 -->|"precedes"| thr22
    thr3 -->|"precedes"| thr23
    thr3 -->|"precedes"| thr24
    thr3 -->|"precedes"| thr25
    thr3 -->|"precedes"| thr16
    thr26 ==>|"implemented"| thr17
    thr18 -.->|"enabled"| thr3
    thr2 -->|"precedes"| thr10
    thr4 -.->|"enabled"| thr13
    thr4 -.->|"enabled"| thr8
    thr27 -.->|"enabled"| thr4
    thr13 -->|"precedes"| thr12
    thr13 -->|"precedes"| thr15
    thr13 -->|"precedes"| thr28
    thr15 -.->|"enabled"| thr13
    thr15 -.->|"enabled"| thr3
    thr26 ==>|"implemented"| thr20
    thr29 -->|"precedes"| thr8
    thr30 -->|"precedes"| thr8
    thr31 -->|"precedes"| thr6
    thr32 -->|"precedes"| thr6
    thr33 -->|"precedes"| thr6
    thr30 ==>|"implemented"| thr31
    thr32 -->|"precedes"| thr29
    thr32 -->|"precedes"| thr30
    thr32 -->|"precedes"| thr34
    thr26 ==>|"implemented"| thr34
    thr9 -->|"precedes"| thr30
    thr9 -->|"precedes"| thr29
    thr17 -->|"precedes"| thr14
    thr35 -->|"precedes"| thr14
    thr1 -->|"precedes"| thr3
    thr1 -->|"precedes"| thr4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35 threat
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
| `precedes` | [Azure - Valid Credentials](azure-valid-credentials.md) | sequence | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `precedes` | [Azure - Gather Application Information](azure-gather-application-information.md) | sequence | Adversaries obtain minimal access (often as a standard user or via an external account) in the target Azure AD tenant, then utilizes API endpoints and tools, such as Azure CLI, PowerShell modules (e.g., MSOnline, Microsoft.Graph), or custom scripts, to list all registered applications. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://securitylabs.datadoghq.com/articles/i-spy-escalating-to-entra-id-global-admin/](https://securitylabs.datadoghq.com/articles/i-spy-escalating-to-entra-id-global-admin/) |
| Public | 2 | [https://pushsecurity.com/blog/identity-attacks-in-the-wild/](https://pushsecurity.com/blog/identity-attacks-in-the-wild/) |
| Public | 3 | [https://labs.withsecure.com/publications/performing-and-preventing-attacks-on-azure-cloud-environments-through-azure-devops](https://labs.withsecure.com/publications/performing-and-preventing-attacks-on-azure-cloud-environments-through-azure-devops) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `bb2501d5-99c7-44a6-ac5a-9510102d6611` |
| Schema | `threat::1.1` |
| Version | `2` |
| Created | `2025-08-25` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
