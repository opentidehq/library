[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - KeyVault Dumping

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-17 · TLP:CLEAR*

In this threat vector an attacker extracts secrets, certificates, or keys from an 
Azure Key Vault to facilitate further attacks or lateral movement within the environment.

### Example Attack Scenario

After compromising an Azure AD account, this account has roles like Key Vault Contributor 
on a resource group but lacks direct Key Vault data read access through RBAC. However, 
the vault is configured with traditional access policies instead of RBAC, allowing 
the attacker to add their own user or service principal to the policy with all permissions. 
After updating the policy, the attacker can now dump all secrets, keys, and certificates 
stored in Key Vault, including API keys, credentials, and cryptographic material 
for critical applications.

### Attack Goals and Impact

The primary goal is to gain **unauthorized access** to highly sensitive material 
such as application secrets, encryption keys, database credentials, or signing certificates. 
This can lead to:
- Complete compromise of applications relying on Key Vault for secure secret storage
- Lateral movement by using dumped secrets to authenticate to other Azure resources
- Escalation of privileges by harvesting secrets that give broader access within the Azure environment
- Undetected persistence if logging is disabled or improperly configured on the Key Vault.

Business impact can include significant data breaches, loss of integrity for business 
processes, and regulatory repercussions due to exposure of protected credentials.

### Attack Flow and Methodology

- The attacker compromises a privileged Azure account or service principal.
- They enumerate assigned roles and discover Key Vault Contributor permission on a resource group.
- If the targeted Key Vault uses access policies instead of RBAC, the contributor 
can add themselves to the vault’s access policy with full access rights.
- With the new policy, the attacker calls Key Vault data plane APIs to list and 
retrieve all stored keys, certificates, and secrets. For example:
  - `Microsoft.KeyVault/vaults/secrets/getSecret/action`
  - `Microsoft.KeyVault/vaults/certificates/read`
  - `Microsoft.KeyVault/vaults/keys/read`
- Extracted credentials are used to access protected resources elsewhere, potentially 
chaining this access for lateral movement.
- If Key Vault logging is not enabled, this activity may go undetected unless anomalous 
pattern detection (such as sudden bulk secret access or policy changes) triggers alerts.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Azure::Security::Key Vault, Entra ID |
| ATT&CK | [`T1555.005`](https://attack.mitre.org/techniques/T1555/005) Credentials from Password Stores: Password Managers<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must compromise an Azure AD account, through phishing,
token theft or different means.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Key Vault<br>reconnaissance +5"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - Key Vault<br>persistence +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Tampering | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1555.005`](https://attack.mitre.org/techniques/T1555/005) | Credentials from Password Stores: Password Managers | Credential Access | *No rule* | Adversaries may acquire user credentials from third-party password managers. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - KeyVault Dumping
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Key Vault<br>reconnaissance"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr5{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr24{{"Azure - Gather Application<br>Information"}}
        thr25{{"Azure - Gather Role<br>Information"}}
        thr33{{"Azure - Storage Blobs<br>Reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr29{{"Spearphishing Link"}}
        thr30{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Azure - Key Vault<br>persistence"}}
        thr12{{"Azure - App registration<br>persistence"}}
        thr19{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr20{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr16{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr11{{"Azure AD Connect abuse"}}
        thr22{{"Azure app registration -<br>privilege escalation"}}
        thr23{{"Azure - Principal<br>Impersonation"}}
        thr28{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr13{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr27{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr1{{"Azure - KeyVault Dumping"}}
        thr4{{"Azure - Valid Credentials"}}
        thr7{{"Secrets stored in<br>repository"}}
        thr8{{"Resource Secret Reveal in<br>Azure"}}
        thr10{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr14{{"Ghost logins attempts"}}
        thr21{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr9{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr26{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr31{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr15{{"Azure - Hijack Entra ID<br>Applications"}}
        thr18{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr17{{"MS 365 admin compromised<br>account"}}
    thr32{{"Azure - Storage account<br>reconnaissance"}}
    thr1 -.->|"enabled"| thr2
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr5
    thr1 <-.->|"synergize"| thr6
    thr1 <-.->|"synergize"| thr7
    thr1 <-.->|"synergize"| thr8
    thr6 ==>|"implemented"| thr2
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr3
    thr4 -->|"precedes"| thr9
    thr4 -->|"precedes"| thr10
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
    thr21 ==>|"implemented"| thr10
    thr11 -.->|"enabled"| thr4
    thr22 -->|"precedes"| thr12
    thr22 -.->|"enabled"| thr23
    thr22 -.->|"enabled"| thr4
    thr22 -.->|"enabled"| thr24
    thr23 -->|"precedes"| thr4
    thr23 -->|"precedes"| thr24
    thr21 ==>|"implemented"| thr14
    thr24 -.->|"enabled"| thr25
    thr24 -.->|"enabled"| thr5
    thr26 -.->|"enabled"| thr24
    thr25 -->|"precedes"| thr9
    thr25 -->|"precedes"| thr27
    thr25 -->|"precedes"| thr28
    thr27 -.->|"enabled"| thr25
    thr27 -.->|"enabled"| thr4
    thr29 -->|"precedes"| thr5
    thr30 -->|"precedes"| thr5
    thr10 -->|"precedes"| thr3
    thr31 -->|"precedes"| thr3
    thr8 ==>|"implemented"| thr3
    thr8 ==>|"implemented"| thr32
    thr8 ==>|"implemented"| thr2
    thr8 -.->|"enabled"| thr4
    thr8 <-.->|"synergize"| thr6
    thr32 -.->|"enabled"| thr33
    thr32 -.->|"enabled"| thr4
    thr32 -.->|"enabled"| thr3
    thr32 -.->|"enabled"| thr5
    thr33 -.->|"enabled"| thr32
    thr33 -.->|"enabled"| thr4
    thr33 -.->|"enabled"| thr3
    thr33 -.->|"enabled"| thr5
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
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `enabled` | [Azure - Key Vault reconnaissance](azure-key-vault-reconnaissance.md) | support | Adversaries must first compromise user accounts, service principals, or managed identities that already possess some level of Azure access. |
| `synergize` | [Azure - Key Vault persistence](azure-key-vault-persistence.md) | support | Adversaries must first gain access to an Azure environment, typically through compromised user accounts, service principals, or managed identities. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |
| `synergize` | [Secrets stored in repository](secrets-stored-in-repository.md) | support | Threat actors are scanning for stored secrets in developer's source code repositories leaked by design or by mistake from the engineering teams. |
| `synergize` | [Resource Secret Reveal in Azure](resource-secret-reveal-in-azure.md) | support | Adversaries obtains sufficient privileges (via phishing, misconfigurations, lateral movement, or exploitation of weak access controls). |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://securitylabs.datadoghq.com/articles/escalating-privileges-to-read-secrets-with-azure-key-vault-access-policies/](https://securitylabs.datadoghq.com/articles/escalating-privileges-to-read-secrets-with-azure-key-vault-access-policies/) |
| Public | 2 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT604/AZT604-3/](https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT604/AZT604-3/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `09aec351-7dfb-4cde-8570-d3c7a36e1241` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-16` |
| Modified | `2025-09-17` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
