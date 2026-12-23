[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Key Vault reconnaissance

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-08 · TLP:CLEAR*

Azure Key Vault reconnaissance refers to the techniques and activities adversaries 
use to discover, enumerate, and gather information about Azure Key Vault resources 
within a target environment. The goal is to identify valuable secrets, misconfigurations, 
and potential attack paths, often as a precursor to privilege escalation, lateral movement, 
or data exfiltration.

## Why Azure Key Vaults Are Targeted

- **High Value**: Key Vaults store cryptographic keys, secrets (like API keys and passwords), 
and certificates, making them attractive to attackers.
- **Widespread Usage**: They are commonly used by organizations to manage sensitive 
information for applications and services.

## Common Reconnaissance Techniques

### Enumeration of Key Vaults

Attackers with the `Microsoft.KeyVault/vaults/read` permission can list all Key 
Vaults in a subscription, revealing vault names and resource groups. This helps 
identify which vaults to target based on naming conventions or access policies.

- **Azure CLI Example**:  
  `az keyvault list --query "[].{Name:name, ResourceGroup:resourceGroup}" -o table`

### Listing Keys, Secrets, and Certificates

Once a vault is identified, attackers may attempt to enumerate keys, secrets, and 
certificates within it, provided they have appropriate permissions. This can expose 
metadata that hints at the vault’s contents and potential value.

- **Azure CLI Example**:  
  `az keyvault secret list --vault-name  --query "[].{Name:name, Enabled:attributes.enabled}" -o table`

### Access Policy and RBAC Reconnaissance

Attackers may enumerate access policies and RBAC assignments to identify users, 
service principals, or managed identities with privileged access. Misconfigurations 
or excessive permissions can be exploited for further attacks.

- **Azure CLI Example**:  
  `az keyvault show --name  --query "properties.accessPolicies[].{ObjectId:objectId, Permissions:permissions}"`

### Control Plane vs. Data Plane Enumeration

Reconnaissance can occur via both the management/control plane (e.g., Azure Resource Manager API) 
and the data plane (direct Key Vault API). Weak separation or insufficient RBAC 
enforcement between these planes can increase risk.

### Exploiting Network and Access Misconfigurations

Attackers may probe for Key Vaults with public network access enabled or weak firewall 
rules, increasing the likelihood of successful enumeration and subsequent attacks.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Azure::Security::Key Vault, Entra ID, Serverless, Application Layer::HTTP, AWS::Compute::EC2, Database Management::PostgreSQL, Database Management::MongoDB, Kerberos |
| ATT&CK | [`T1555.006`](https://attack.mitre.org/techniques/T1555/006) Credentials from Password Stores: Cloud Secrets Management Stores<br>[`T1082`](https://attack.mitre.org/techniques/T1082) System Information Discovery<br>[`T1555`](https://attack.mitre.org/techniques/T1555) Credentials from Password Stores |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must first compromise user accounts, service principals, or managed 
identities that already possess some level of Azure access.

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
        kc6(["Persistence<br>Azure - Key Vault<br>persistence +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +4"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - KeyVault Dumping<br>+7"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - Soft-Delete<br>Recovery +1"])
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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Elevation of privilege<br>Tampering | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| Database Management::PostgreSQL | PostgreSQL open-source relational database |
| Database Management::MongoDB | MongoDB NoSQL document database |
| Kerberos | Kerberos network authentication protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1555`](https://attack.mitre.org/techniques/T1555) | Credentials from Password Stores | Credential Access | *No rule* | Adversaries may search for common password storage locations to obtain user credentials. |
| [`T1555.006`](https://attack.mitre.org/techniques/T1555/006) | Credentials from Password Stores: Cloud Secrets Management Stores | Credential Access | *No rule* | Adversaries may acquire credentials from cloud-native secret management solutions such as AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and Terraform Vault. |
| [`T1082`](https://attack.mitre.org/techniques/T1082) | System Information Discovery | Discovery | *No rule* | An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Key Vault reconnaissance
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Key Vault<br>reconnaissance"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr5{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr10{{"Azure - Gather Victim Data"}}
        thr11{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr12{{"Azure - Storage container<br>reconnaissance"}}
        thr31{{"Azure - Gather Application<br>Information"}}
        thr32{{"Azure - Gather Role<br>Information"}}
        thr38{{"Azure - Gather User<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr36{{"Spearphishing Link"}}
        thr37{{"Spearphishing Attachment"}}
        thr40{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr42{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr41{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr6{{"Azure - Key Vault<br>persistence"}}
        thr20{{"Azure - App registration<br>persistence"}}
        thr27{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr28{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr24{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr19{{"Azure AD Connect abuse"}}
        thr29{{"Azure app registration -<br>privilege escalation"}}
        thr30{{"Azure - Principal<br>Impersonation"}}
        thr35{{"Cloud IAM role assumption"}}
        thr39{{"Azure - Elevated Access<br>Toggle"}}
    end
    subgraph lane7["Execution"]
        thr21{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr34{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr2{{"Azure - KeyVault Dumping"}}
        thr4{{"Azure - Valid Credentials"}}
        thr7{{"Secrets stored in<br>repository"}}
        thr8{{"Resource Secret Reveal in<br>Azure"}}
        thr15{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr17{{"MFA Bypass Techniques"}}
        thr22{{"Ghost logins attempts"}}
        thr43{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr16{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr18{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr33{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr23{{"Azure - Hijack Entra ID<br>Applications"}}
        thr26{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr9{{"Azure - Soft-Delete<br>Recovery"}}
        thr13{{"Azure - Backup Delete"}}
    end
    thr14{{"Azure - Storage account<br>reconnaissance"}}
    thr25{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 <-.->|"synergize"| thr6
    thr2 <-.->|"synergize"| thr7
    thr2 <-.->|"synergize"| thr8
    thr9 -.->|"enabled"| thr1
    thr9 -.->|"enabled"| thr5
    thr9 -.->|"enabled"| thr3
    thr9 -.->|"enabled"| thr10
    thr9 -.->|"enabled"| thr11
    thr9 -.->|"enabled"| thr12
    thr9 ==>|"implemented"| thr4
    thr9 <-.->|"synergize"| thr13
    thr8 -.->|"enabled"| thr9
    thr8 ==>|"implemented"| thr1
    thr8 ==>|"implemented"| thr3
    thr8 ==>|"implemented"| thr14
    thr8 -.->|"enabled"| thr4
    thr8 <-.->|"synergize"| thr6
    thr15 -->|"precedes"| thr3
    thr16 -->|"precedes"| thr3
    thr17 ==>|"implemented"| thr15
    thr4 -->|"precedes"| thr18
    thr4 -->|"precedes"| thr15
    thr4 -->|"precedes"| thr19
    thr4 -->|"precedes"| thr20
    thr4 -->|"precedes"| thr21
    thr4 -->|"precedes"| thr22
    thr4 -->|"precedes"| thr23
    thr4 -->|"precedes"| thr24
    thr4 -->|"precedes"| thr25
    thr4 -->|"precedes"| thr26
    thr4 -->|"precedes"| thr27
    thr4 -->|"precedes"| thr28
    thr19 -.->|"enabled"| thr4
    thr29 -->|"precedes"| thr20
    thr29 -.->|"enabled"| thr30
    thr29 -.->|"enabled"| thr4
    thr29 -.->|"enabled"| thr31
    thr30 -->|"precedes"| thr4
    thr30 -->|"precedes"| thr31
    thr17 ==>|"implemented"| thr22
    thr31 -.->|"enabled"| thr32
    thr31 -.->|"enabled"| thr5
    thr33 -.->|"enabled"| thr31
    thr32 -->|"precedes"| thr18
    thr32 -->|"precedes"| thr34
    thr32 -->|"precedes"| thr35
    thr34 -.->|"enabled"| thr32
    thr34 -.->|"enabled"| thr4
    thr36 -->|"precedes"| thr5
    thr37 -->|"precedes"| thr5
    thr14 -.->|"enabled"| thr11
    thr14 -.->|"enabled"| thr4
    thr14 -.->|"enabled"| thr3
    thr14 -.->|"enabled"| thr5
    thr11 -.->|"enabled"| thr14
    thr11 -.->|"enabled"| thr4
    thr11 -.->|"enabled"| thr3
    thr11 -.->|"enabled"| thr5
    thr10 -->|"precedes"| thr37
    thr10 -->|"precedes"| thr36
    thr12 -.->|"enabled"| thr14
    thr12 -.->|"enabled"| thr4
    thr12 -.->|"enabled"| thr3
    thr12 -.->|"enabled"| thr5
    thr13 -.->|"enabled"| thr3
    thr13 -.->|"enabled"| thr32
    thr13 -.->|"enabled"| thr38
    thr13 -.->|"enabled"| thr39
    thr40 -->|"precedes"| thr38
    thr41 -->|"precedes"| thr38
    thr42 -->|"precedes"| thr38
    thr37 ==>|"implemented"| thr40
    thr41 -->|"precedes"| thr36
    thr41 -->|"precedes"| thr37
    thr41 -->|"precedes"| thr43
    thr17 ==>|"implemented"| thr43
    thr38 -->|"precedes"| thr39
    thr4 -->|"precedes"| thr39
    thr39 -->|"precedes"| thr20
    thr39 -->|"precedes"| thr6
    thr6 ==>|"implemented"| thr1
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41,thr42,thr43 threat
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
| `implements` | [Azure - Key Vault persistence](azure-key-vault-persistence.md) | atomicity | Adversaries must first gain access to an Azure environment, typically through compromised user accounts, service principals, or managed identities. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.azure-sec.com/labs/azure-key-vault-secrets-exfiltration](https://www.azure-sec.com/labs/azure-key-vault-secrets-exfiltration) |
| Public | 2 | [https://learn.microsoft.com/en-us/azure/key-vault/general/security-features](https://learn.microsoft.com/en-us/azure/key-vault/general/security-features) |
| Public | 3 | [https://cirriustech.co.uk/blog/azure-vault-recon/](https://cirriustech.co.uk/blog/azure-vault-recon/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `81338b90-f80c-40cc-8a57-ba97cdf86948` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2025-06-16` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
