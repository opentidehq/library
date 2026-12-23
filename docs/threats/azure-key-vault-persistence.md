[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Key Vault persistence

*Threat vector · `threat::1.0` · version 2 · modified 2025-09-04 · TLP:CLEAR*

Key Vault persistence refers to techniques attackers use to maintain ongoing, unauthorized 
access to Azure Key Vault and its contents—such as secrets, keys, and certificates—after 
initial compromise or detection. This persistence is typically achieved by modifying 
Key Vault access policies to grant permissions to additional malicious accounts 
or identities.

## How persistence is achieved

- **Access policy modification:**  
  - Attackers with sufficient permissions (such as `Microsoft.KeyVault/vaults/write` 
  or `Microsoft.KeyVault/vaults/accessPolicies/write`) can add their own user account 
  or a service principal to the Key Vault's access policy.
  - This allows the attacker to maintain access even if their original account is 
  disabled or monitored.
- **Privilege escalation:**  
  - Misconfigured roles, such as the "Key Vault Contributor" role, can be exploited 
  to grant data access rights, despite the role's intended purpose being limited 
  to management of the Key Vault resource itself.
  - This is possible because the role includes permissions to modify access policies, 
  enabling self-granting of data plane access.

## Attack scenarios

- **Initial access:**  
  - An attacker gains access to an account with Key Vault management permissions, 
  often via phishing or credential theft.
- **Privilege Escalation:**  
  - The attacker uses their permissions to modify Key Vault access policies, granting 
  themselves (or a controlled account) permissions to read, list, or decrypt secrets, 
  keys, and certificates.
- **Persistence:**  
  - The attacker adds additional malicious accounts or service principals to the 
  access policy, ensuring continued access even if their original account is blocked.
- **Data exfiltration and abuse:**  
  - With persistent access, the attacker can periodically extract secrets, keys, 
  or certificates, and use these to compromise other cloud workloads, disrupt operations, 
  or abuse services.

## Real-world risks

- **Data exposure:**  
  - Unauthorized access to secrets (e.g., API keys, connection strings, tokens) 
  can lead to broader system compromise.
- **Compromised credentials:**  
  - Stolen secrets can be used to access other Azure resources or external systems.
- **Stealthy Persistence:**  
  - Attackers can maintain long-term access, making detection and recovery difficult.
- **Service disruption and abuse:**  
  - Attackers may alter configurations, disrupt services, or deploy unauthorized 
  resources using stolen credentials.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Azure::Security::Entra ID, AWS::Storage, Azure::Security::Key Vault, Entra ID, Web Servers, Application Layer::HTTP, Azure, Serverless, Azure::Compute::Virtual Machines, AWS::Compute::EC2 |
| ATT&CK | [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials<br>[`T1548`](https://attack.mitre.org/techniques/T1548) Abuse Elevation Control Mechanism<br>[`T1555.006`](https://attack.mitre.org/techniques/T1555/006) Credentials from Password Stores: Cloud Secrets Management Stores |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must first gain access to an Azure environment, typically through compromised 
user accounts, service principals, or managed identities.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather User<br>Information +6"])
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
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+7"])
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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Lose Capabilities<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Business disruption |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure<br>Modify configuration<br>Modify privileges<br>Modify data | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify privileges or permissions<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Azure | Microsoft Azure cloud platform |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1548`](https://attack.mitre.org/techniques/T1548) | Abuse Elevation Control Mechanism | Privilege Escalation | *No rule* | Adversaries may circumvent mechanisms designed to control privilege elevation to gain higher-level permissions. |
| [`T1555.006`](https://attack.mitre.org/techniques/T1555/006) | Credentials from Password Stores: Cloud Secrets Management Stores | Credential Access | *No rule* | Adversaries may acquire credentials from cloud-native secret management solutions such as AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and Terraform Vault. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Key Vault persistence
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"Azure - Gather User<br>Information"}}
        thr6{{"Azure - Key Vault<br>reconnaissance"}}
        thr7{{"Azure - Gather Resource<br>Data"}}
        thr11{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr33{{"Azure - Gather Application<br>Information"}}
        thr34{{"Azure - Gather Role<br>Information"}}
        thr39{{"Azure - Storage Blobs<br>Reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr13{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr15{{"Social engineering attack<br>using Microsoft Teams"}}
        thr16{{"Spearphishing Attachment"}}
        thr17{{"Spearphishing Link"}}
    end
    subgraph lane3["Social Engineering"]
        thr14{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr1{{"Azure - Key Vault<br>persistence"}}
        thr3{{"Azure - App registration<br>persistence"}}
        thr29{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr30{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr26{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr2{{"Azure - Elevated Access<br>Toggle"}}
        thr22{{"Azure AD Connect abuse"}}
        thr31{{"Azure app registration -<br>privilege escalation"}}
        thr32{{"Azure - Principal<br>Impersonation"}}
        thr37{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr23{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr36{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr5{{"Azure - Valid Credentials"}}
        thr8{{"Azure - KeyVault Dumping"}}
        thr9{{"Secrets stored in<br>repository"}}
        thr10{{"Resource Secret Reveal in<br>Azure"}}
        thr18{{"SIM-card swapping"}}
        thr19{{"MFA Bypass Techniques"}}
        thr21{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr24{{"Ghost logins attempts"}}
    end
    subgraph lane9["Lateral Movement"]
        thr20{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr35{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr38{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane10["Collection"]
        thr25{{"Azure - Hijack Entra ID<br>Applications"}}
        thr28{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr12{{"Azure - Storage account<br>reconnaissance"}}
    thr27{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr1 ==>|"implemented"| thr6
    thr6 -.->|"enabled"| thr5
    thr6 -.->|"enabled"| thr7
    thr8 <-.->|"synergize"| thr1
    thr8 <-.->|"synergize"| thr9
    thr8 <-.->|"synergize"| thr10
    thr8 -.->|"enabled"| thr6
    thr8 -.->|"enabled"| thr7
    thr8 -.->|"enabled"| thr5
    thr8 -.->|"enabled"| thr11
    thr10 <-.->|"synergize"| thr1
    thr10 ==>|"implemented"| thr7
    thr10 ==>|"implemented"| thr12
    thr10 ==>|"implemented"| thr6
    thr10 -.->|"enabled"| thr5
    thr13 -->|"precedes"| thr4
    thr14 -->|"precedes"| thr4
    thr15 -->|"precedes"| thr4
    thr16 ==>|"implemented"| thr13
    thr14 -->|"precedes"| thr17
    thr14 -->|"precedes"| thr16
    thr14 -->|"precedes"| thr18
    thr19 ==>|"implemented"| thr18
    thr5 -->|"precedes"| thr20
    thr5 -->|"precedes"| thr21
    thr5 -->|"precedes"| thr22
    thr5 -->|"precedes"| thr3
    thr5 -->|"precedes"| thr23
    thr5 -->|"precedes"| thr24
    thr5 -->|"precedes"| thr25
    thr5 -->|"precedes"| thr26
    thr5 -->|"precedes"| thr27
    thr5 -->|"precedes"| thr28
    thr5 -->|"precedes"| thr29
    thr5 -->|"precedes"| thr30
    thr19 ==>|"implemented"| thr21
    thr22 -.->|"enabled"| thr5
    thr31 -->|"precedes"| thr3
    thr31 -.->|"enabled"| thr32
    thr31 -.->|"enabled"| thr5
    thr31 -.->|"enabled"| thr33
    thr32 -->|"precedes"| thr5
    thr32 -->|"precedes"| thr33
    thr19 ==>|"implemented"| thr24
    thr33 -.->|"enabled"| thr34
    thr33 -.->|"enabled"| thr11
    thr35 -.->|"enabled"| thr33
    thr34 -->|"precedes"| thr20
    thr34 -->|"precedes"| thr36
    thr34 -->|"precedes"| thr37
    thr36 -.->|"enabled"| thr34
    thr36 -.->|"enabled"| thr5
    thr17 -->|"precedes"| thr11
    thr16 -->|"precedes"| thr11
    thr21 -->|"precedes"| thr7
    thr38 -->|"precedes"| thr7
    thr12 -.->|"enabled"| thr39
    thr12 -.->|"enabled"| thr5
    thr12 -.->|"enabled"| thr7
    thr12 -.->|"enabled"| thr11
    thr39 -.->|"enabled"| thr12
    thr39 -.->|"enabled"| thr5
    thr39 -.->|"enabled"| thr7
    thr39 -.->|"enabled"| thr11
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39 threat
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

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://securitylabs.datadoghq.com/articles/escalating-privileges-to-read-secrets-with-azure-key-vault-access-policies/](https://securitylabs.datadoghq.com/articles/escalating-privileges-to-read-secrets-with-azure-key-vault-access-policies/) |
| Public | 2 | [https://nhimg.org/secrets-exposure-via-azure-key-vault-role](https://nhimg.org/secrets-exposure-via-azure-key-vault-role) |
| Public | 3 | [https://learn.microsoft.com/en-us/azure/key-vault/general/overview](https://learn.microsoft.com/en-us/azure/key-vault/general/overview) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `bcf3bb96-ed97-4853-98ab-937c2d214f4e` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-06-12` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
