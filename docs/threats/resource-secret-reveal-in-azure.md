[Catalogue](../README.md) / [Threat vectors](README.md)

# Resource Secret Reveal in Azure

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-15 · TLP:CLEAR*

The following threat vector involves adversaries accessing sensitive secrets, keys, 
or credentials stored or used by Azure resources such as KeyVaults, Storage Accounts, 
Automation Accounts, or within deployment histories.

### Example Attack Scenario

An attacker with sufficient privileged access in Azure exploits misconfigured permissions, 
allowing them to access a Storage Account and execute the `listkeys` action. This 
reveals access keys that grant full control over the account's data. Alternatively, 
by editing or viewing Azure Automation Account runbooks or Resource Group deployment 
history, the attacker discovers embedded credentials or secrets used in automation 
processes, which may then be used to escalate privileges or move laterally within 
the environment.

### Attack Goals and Impact

- **Primary goal:** Exfiltrate sensitive secrets, such as Storage Account access 
keys, service principal credentials, KeyVault secrets, or any plaintext credentials 
exposed in ARM templates or automation runbooks.
- **Impact:** Once these secrets are exposed, attackers can impersonate service 
identities, gain unauthorized access to data, break the integrity and confidentiality 
of cloud services, or launch further attacks including data exfiltration, lateral 
movement, persistence, or privilege escalation.

### Attack Flow and Methodology

- **Reconnaissance:** Identifies potential resources containing secrets, such as 
Storage Accounts, Automation Accounts, or deployment resource groups.
- **Execution:** 
    - For Storage Accounts: Executes `Microsoft.Storage/storageAccounts/listkeys/action` 
    to dump access keys.
    - For Automation Accounts: Edits or reviews runbooks to extract embedded credentials.
    - For Resource Groups: Reads deployment history to extract secrets/credentials 
    embedded in ARM templates.
- **Objective:** Uses the exfiltrated secrets to access additional resources, escalate 
privileges, or maintain persistence in the Azure environment.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Credential Access |
| Surface | Azure, Azure::Security::Entra ID, Azure::Security::Key Vault, AWS::Storage |
| ATT&CK | [`T1552`](https://attack.mitre.org/techniques/T1552) Unsecured Credentials<br>[`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping<br>[`T1555`](https://attack.mitre.org/techniques/T1555) Credentials from Password Stores |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries obtains sufficient privileges (via phishing,
misconfigurations, lateral movement, or exploitation of
weak access controls).

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Key Vault<br>reconnaissance +8"])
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
        kc13(["Credential Access<br>this threat"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc4,kc6,kc8,kc11,kc12,kc14,kc15,kc17 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | IP Loss<br>Reputational Damages<br>Identity Theft<br>Business disruption | Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Modify privileges | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify privileges or permissions |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| AWS::Storage | AWS storage services |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |
| [`T1552`](https://attack.mitre.org/techniques/T1552) | Unsecured Credentials | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search compromised systems to find and obtain insecurely stored credentials. |
| [`T1555`](https://attack.mitre.org/techniques/T1555) | Credentials from Password Stores | Credential Access | *No rule* | Adversaries may search for common password storage locations to obtain user credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Resource Secret Reveal in Azure
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr5{{"Azure - Key Vault<br>reconnaissance"}}
        thr6{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr10{{"Azure - Gather Victim Data"}}
        thr11{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr12{{"Azure - Storage container<br>reconnaissance"}}
        thr29{{"Azure - Gather Application<br>Information"}}
        thr30{{"Azure - Gather Role<br>Information"}}
        thr38{{"Azure - Gather User<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr34{{"Spearphishing Link"}}
        thr35{{"Spearphishing Attachment"}}
        thr40{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr42{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr41{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr3{{"Azure - Key Vault<br>persistence"}}
        thr17{{"Azure - App registration<br>persistence"}}
        thr24{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr25{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr21{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr16{{"Azure AD Connect abuse"}}
        thr27{{"Azure app registration -<br>privilege escalation"}}
        thr28{{"Azure - Principal<br>Impersonation"}}
        thr33{{"Cloud IAM role assumption"}}
        thr39{{"Azure - Elevated Access<br>Toggle"}}
    end
    subgraph lane7["Execution"]
        thr18{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr32{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr1{{"Resource Secret Reveal in<br>Azure"}}
        thr2{{"Azure - KeyVault Dumping"}}
        thr4{{"Secrets stored in<br>repository"}}
        thr7{{"Azure - Valid Credentials"}}
        thr15{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr19{{"Ghost logins attempts"}}
        thr26{{"MFA Bypass Techniques"}}
        thr43{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr14{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr31{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr36{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane10["Collection"]
        thr20{{"Azure - Hijack Entra ID<br>Applications"}}
        thr23{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr9{{"Azure - Soft-Delete<br>Recovery"}}
        thr13{{"Azure - Backup Delete"}}
    end
    thr22{{"MS 365 admin compromised<br>account"}}
    thr37{{"Azure - Storage account<br>reconnaissance"}}
    thr2 <-.->|"synergize"| thr1
    thr2 <-.->|"synergize"| thr3
    thr2 <-.->|"synergize"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -.->|"enabled"| thr7
    thr2 -.->|"enabled"| thr8
    thr1 -.->|"enabled"| thr9
    thr9 -.->|"enabled"| thr8
    thr9 -.->|"enabled"| thr6
    thr9 -.->|"enabled"| thr10
    thr9 -.->|"enabled"| thr5
    thr9 -.->|"enabled"| thr11
    thr9 -.->|"enabled"| thr12
    thr9 ==>|"implemented"| thr7
    thr9 <-.->|"synergize"| thr13
    thr3 ==>|"implemented"| thr5
    thr5 -.->|"enabled"| thr7
    thr5 -.->|"enabled"| thr6
    thr7 -->|"precedes"| thr14
    thr7 -->|"precedes"| thr15
    thr7 -->|"precedes"| thr16
    thr7 -->|"precedes"| thr17
    thr7 -->|"precedes"| thr18
    thr7 -->|"precedes"| thr19
    thr7 -->|"precedes"| thr20
    thr7 -->|"precedes"| thr21
    thr7 -->|"precedes"| thr22
    thr7 -->|"precedes"| thr23
    thr7 -->|"precedes"| thr24
    thr7 -->|"precedes"| thr25
    thr26 ==>|"implemented"| thr15
    thr16 -.->|"enabled"| thr7
    thr27 -->|"precedes"| thr17
    thr27 -.->|"enabled"| thr28
    thr27 -.->|"enabled"| thr7
    thr27 -.->|"enabled"| thr29
    thr28 -->|"precedes"| thr7
    thr28 -->|"precedes"| thr29
    thr26 ==>|"implemented"| thr19
    thr29 -.->|"enabled"| thr30
    thr29 -.->|"enabled"| thr8
    thr31 -.->|"enabled"| thr29
    thr30 -->|"precedes"| thr14
    thr30 -->|"precedes"| thr32
    thr30 -->|"precedes"| thr33
    thr32 -.->|"enabled"| thr30
    thr32 -.->|"enabled"| thr7
    thr34 -->|"precedes"| thr8
    thr35 -->|"precedes"| thr8
    thr15 -->|"precedes"| thr6
    thr36 -->|"precedes"| thr6
    thr10 -->|"precedes"| thr35
    thr10 -->|"precedes"| thr34
    thr11 -.->|"enabled"| thr37
    thr11 -.->|"enabled"| thr7
    thr11 -.->|"enabled"| thr6
    thr11 -.->|"enabled"| thr8
    thr37 -.->|"enabled"| thr11
    thr37 -.->|"enabled"| thr7
    thr37 -.->|"enabled"| thr6
    thr37 -.->|"enabled"| thr8
    thr12 -.->|"enabled"| thr37
    thr12 -.->|"enabled"| thr7
    thr12 -.->|"enabled"| thr6
    thr12 -.->|"enabled"| thr8
    thr13 -.->|"enabled"| thr6
    thr13 -.->|"enabled"| thr30
    thr13 -.->|"enabled"| thr38
    thr13 -.->|"enabled"| thr39
    thr40 -->|"precedes"| thr38
    thr41 -->|"precedes"| thr38
    thr42 -->|"precedes"| thr38
    thr35 ==>|"implemented"| thr40
    thr41 -->|"precedes"| thr34
    thr41 -->|"precedes"| thr35
    thr41 -->|"precedes"| thr43
    thr26 ==>|"implemented"| thr43
    thr38 -->|"precedes"| thr39
    thr7 -->|"precedes"| thr39
    thr39 -->|"precedes"| thr17
    thr39 -->|"precedes"| thr3
    thr1 ==>|"implemented"| thr6
    thr1 ==>|"implemented"| thr37
    thr1 ==>|"implemented"| thr5
    thr1 -.->|"enabled"| thr7
    thr1 <-.->|"synergize"| thr3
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
| `implemented` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | atomicity | An adversary may obtain information and data within a resource. |
| `implemented` | [Azure - Storage account reconnaissance](azure-storage-account-reconnaissance.md) | atomicity | Adversaries need to scan and discover publicly accessible storage containers by guessing or enumerating storage account and container names. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `implemented` | [Azure - Key Vault reconnaissance](azure-key-vault-reconnaissance.md) | atomicity | Adversaries must first compromise user accounts, service principals, or managed identities that already possess some level of Azure access. |
| `synergize` | [Azure - Key Vault persistence](azure-key-vault-persistence.md) | support | Adversaries must first gain access to an Azure environment, typically through compromised user accounts, service principals, or managed identities. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT605/AZT605/](https://microsoft.github.io/Azure-Threat-Research-Matrix/CredentialAccess/AZT605/AZT605/) |
| Public | 2 | [https://learn.microsoft.com/en-us/azure/defender-for-cloud/secrets-scanning](https://learn.microsoft.com/en-us/azure/defender-for-cloud/secrets-scanning) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `37381f28-ad9f-40c3-80f8-d8a82d6ce9a3` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-15` |
| Modified | `2025-09-15` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
