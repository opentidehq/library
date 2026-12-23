[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Soft-Delete Recovery

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-19 · TLP:CLEAR*

The following threat vector deals with adversaries exploiting the soft-delete state 
of resources to restore sensitive or critical data that was intended for deletion. 
Below is a detailed analysis including an example scenario, attack goals and impact, 
and attack flow.

### Example Attack Scenario

An attacker obtains administrative access to an Azure subscription, targets a critical 
asset—for example, a Key Vault, Storage Account, or a backed-up Virtual Machine—and 
deletes it from the environment. Because Azure’s soft delete is enabled (default 
for many services), the deleted resource enters a "soft-deleted" state rather than 
being permanently erased. The adversary, maintaining access, then restores the asset 
from its soft-deleted state at a later time, thus retrieving encryption keys, sensitive 
secrets, storage blobs, or entire VM backup images. This could be leveraged for 
further compromise, data exfiltration, or extortion, such as during a ransomware 
attack where the goal is to restore and leak or manipulate sensitive data.

### Attack Goals and Impact

- The primary goal is to **retrieve or reinstate sensitive data or backup artifacts** 
which were meant to be irretrievably deleted, thus bypassing standard data sanitization 
or incident response clean-up.
- Attackers may also restore resources to maintain persistence, retrieve secrets, 
or conduct business disruption by manipulating the retention window of these soft-deleted resources.
- The impact includes:
  - **Regaining access to critical secrets or data thought to be purged** (e.g., 
  access keys in a Key Vault, confidential files in a Storage Account, or disk images 
  from VM backups).
  - **Circumventing incident remediation efforts** (e.g., after a ransomware event 
  when defenders try to remove access, attackers reverse the cleanup).
  - **Using restored data for secondary attacks**, such as extortion by leaking 
  previously "deleted" data, or using recovered credentials to move laterally within 
  or outside the environment.

### Attack Flow and Methodology

- **Resource Deletion**: The attacker deletes valuable resources (such as Key Vaults, 
Storage Accounts, or VM Backups).
- **Soft Delete Retention**: Azure's soft-delete feature retains these resources 
for a specified period (typically 14 days by default, extendable up to 180 days).
- **Resource Recovery**: Using recovered or maintained admin access, the attacker 
issues recovery actions, restoring the soft-deleted objects back to an active state, 
and proceeds to exfiltrate or abuse the recovered data.
- **Post-Exploitation**: Data is accessed, secrets are used for persistence or lateral 
movement, or assets are further manipulated or exposed depending on the attacker’s 
objectives.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Impact |
| Surface | Azure, Azure::Security::Entra ID, Azure::Security::Key Vault, AWS::Storage, Azure::Compute::Virtual Machines, Serverless, Entra ID |
| ATT&CK | [`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage<br>[`T1490`](https://attack.mitre.org/techniques/T1490) Inhibit System Recovery<br>[`T1485`](https://attack.mitre.org/techniques/T1485) Data Destruction |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The adversaries must obtain sufficient privileges
on the Azure tenant to interact with resources 
in a soft-deleted state.

**Kill chain** (phase 17 of 18, stage Action on Objectives): … Collection → Exfiltration → **Impact** → Objectives

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound<br>+8"])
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
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+5"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>this threat"])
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
    class kc17 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc17 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc4,kc6,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Modify configuration<br>Modify data | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| AWS::Storage | AWS storage services |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |
| [`T1485`](https://attack.mitre.org/techniques/T1485) | Data Destruction | Impact | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt availability to systems, services, and network resources. |
| [`T1490`](https://attack.mitre.org/techniques/T1490) | Inhibit System Recovery | Impact | *No rule* | Adversaries may delete or remove built-in data and turn off services designed to aid in the recovery of a corrupted system to prevent recovery. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Soft-Delete Recovery
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr4{{"Azure - Gather Victim Data"}}
        thr5{{"Azure - Key Vault<br>reconnaissance"}}
        thr6{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr7{{"Azure - Storage container<br>reconnaissance"}}
        thr30{{"Azure - Gather Application<br>Information"}}
        thr31{{"Azure - Gather Role<br>Information"}}
        thr36{{"Azure - Gather User<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr11{{"Spearphishing Link"}}
        thr12{{"Spearphishing Attachment"}}
        thr38{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr40{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr39{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr16{{"Azure - Key Vault<br>persistence"}}
        thr19{{"Azure - App registration<br>persistence"}}
        thr26{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr27{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr23{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr18{{"Azure AD Connect abuse"}}
        thr28{{"Azure app registration -<br>privilege escalation"}}
        thr29{{"Azure - Principal<br>Impersonation"}}
        thr34{{"Cloud IAM role assumption"}}
        thr37{{"Azure - Elevated Access<br>Toggle"}}
    end
    subgraph lane7["Execution"]
        thr20{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr33{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr10{{"Resource Secret Reveal in<br>Azure"}}
        thr13{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"MFA Bypass Techniques"}}
        thr21{{"Ghost logins attempts"}}
        thr41{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr14{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr17{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr32{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr22{{"Azure - Hijack Entra ID<br>Applications"}}
        thr25{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr1{{"Azure - Soft-Delete<br>Recovery"}}
        thr9{{"Azure - Backup Delete"}}
    end
    thr24{{"MS 365 admin compromised<br>account"}}
    thr35{{"Azure - Storage account<br>reconnaissance"}}
    thr1 -.->|"enabled"| thr2
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr5
    thr1 -.->|"enabled"| thr6
    thr1 -.->|"enabled"| thr7
    thr1 ==>|"implemented"| thr8
    thr1 <-.->|"synergize"| thr9
    thr10 -.->|"enabled"| thr1
    thr11 -->|"precedes"| thr2
    thr12 -->|"precedes"| thr2
    thr13 -->|"precedes"| thr3
    thr14 -->|"precedes"| thr3
    thr15 ==>|"implemented"| thr13
    thr4 -->|"precedes"| thr12
    thr4 -->|"precedes"| thr11
    thr16 ==>|"implemented"| thr5
    thr5 -.->|"enabled"| thr8
    thr5 -.->|"enabled"| thr3
    thr8 -->|"precedes"| thr17
    thr8 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr19
    thr8 -->|"precedes"| thr20
    thr8 -->|"precedes"| thr21
    thr8 -->|"precedes"| thr22
    thr8 -->|"precedes"| thr23
    thr8 -->|"precedes"| thr24
    thr8 -->|"precedes"| thr25
    thr8 -->|"precedes"| thr26
    thr8 -->|"precedes"| thr27
    thr18 -.->|"enabled"| thr8
    thr28 -->|"precedes"| thr19
    thr28 -.->|"enabled"| thr29
    thr28 -.->|"enabled"| thr8
    thr28 -.->|"enabled"| thr30
    thr29 -->|"precedes"| thr8
    thr29 -->|"precedes"| thr30
    thr15 ==>|"implemented"| thr21
    thr30 -.->|"enabled"| thr31
    thr30 -.->|"enabled"| thr2
    thr32 -.->|"enabled"| thr30
    thr31 -->|"precedes"| thr17
    thr31 -->|"precedes"| thr33
    thr31 -->|"precedes"| thr34
    thr33 -.->|"enabled"| thr31
    thr33 -.->|"enabled"| thr8
    thr6 -.->|"enabled"| thr35
    thr6 -.->|"enabled"| thr8
    thr6 -.->|"enabled"| thr3
    thr6 -.->|"enabled"| thr2
    thr35 -.->|"enabled"| thr6
    thr35 -.->|"enabled"| thr8
    thr35 -.->|"enabled"| thr3
    thr35 -.->|"enabled"| thr2
    thr7 -.->|"enabled"| thr35
    thr7 -.->|"enabled"| thr8
    thr7 -.->|"enabled"| thr3
    thr7 -.->|"enabled"| thr2
    thr9 -.->|"enabled"| thr3
    thr9 -.->|"enabled"| thr31
    thr9 -.->|"enabled"| thr36
    thr9 -.->|"enabled"| thr37
    thr38 -->|"precedes"| thr36
    thr39 -->|"precedes"| thr36
    thr40 -->|"precedes"| thr36
    thr12 ==>|"implemented"| thr38
    thr39 -->|"precedes"| thr11
    thr39 -->|"precedes"| thr12
    thr39 -->|"precedes"| thr41
    thr15 ==>|"implemented"| thr41
    thr36 -->|"precedes"| thr37
    thr8 -->|"precedes"| thr37
    thr37 -->|"precedes"| thr19
    thr37 -->|"precedes"| thr16
    thr10 ==>|"implemented"| thr3
    thr10 ==>|"implemented"| thr35
    thr10 ==>|"implemented"| thr5
    thr10 -.->|"enabled"| thr8
    thr10 <-.->|"synergize"| thr16
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41 threat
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
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Azure - Gather Victim Data](azure-gather-victim-data.md) | support | An adversary successfully compromises a user's Azure Active Directory account credentials or session token through phishing, credential theft, or token theft. |
| `enabled` | [Azure - Key Vault reconnaissance](azure-key-vault-reconnaissance.md) | support | Adversaries must first compromise user accounts, service principals, or managed identities that already possess some level of Azure access. |
| `enabled` | [Azure - Storage Blobs Reconnaissance](azure-storage-blobs-reconnaissance.md) | support | Adversaries must have knowledge about the strucuture of Azure Blob Storage and naming conventions, and basic enumeration tools or scripts to carry out reconnaissance-especially when misconfigurations or public access are present. |
| `enabled` | [Azure - Storage container reconnaissance](azure-storage-container-reconnaissance.md) | support | Adversaries need to enumerate and discover publicly accessible or misconfigured Azure storage containers by scanning for storage account names and container names, often using automated tools or scripts, to identify open containers that may expose sensitive data. |
| `implemented` | [Azure - Valid Credentials](azure-valid-credentials.md) | atomicity | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `synergize` | [Azure - Backup Delete](azure-backup-delete.md) | support | Adversaries gain privileged access to an Azure environment, often through phishing, credential theft, or exploitation of misconfigurations, to compromise a global administrator or backup operator account. |
| `enabling` | [Resource Secret Reveal in Azure](resource-secret-reveal-in-azure.md) | support | Adversaries obtains sufficient privileges (via phishing, misconfigurations, lateral movement, or exploitation of weak access controls). |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT704/AZT704/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT704/AZT704/) |
| Public | 2 | [https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/](https://www.microsoft.com/en-us/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4805a7a1-807c-4869-aefe-3047823f64b5` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-18` |
| Modified | `2025-09-19` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
