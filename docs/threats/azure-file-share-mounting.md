[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - File Share Mounting

*Threat vector · `threat::1.1` · version 1 · modified 2025-09-10 · TLP:CLEAR*

In the following threat vector, adversaries leverage Azure Storage Account File 
Shares via NFS or SMB mounts to facilitate or escalate attacks.

## Example Attack Scenario

A typical scenario begins with an attacker stealing or hijacking privileged credentials, 
for example through a “Pass the Cookie” attack on a global administrator account. 
After obtaining administrative access, the adversary extends permissions to external 
users and assigns them high-level roles within the Azure tenant. Leveraging this 
privileged access, the adversary mounts Azure file shares to their own infrastructure, 
laying the groundwork for:
- Massive data exfiltration through direct access to sensitive storage.
- Encrypting and holding file shares hostage for ransom (ransomware).
- Stealthily manipulating or deleting critical business data, including Azure backup sets.

## Attack Goals and Impact

The adversary’s core objectives when mounting file shares are:
- **Data Exfiltration:** Copying sensitive or proprietary data undetected from the 
cloud environment via NFS or SMB mount.
- **Ransomware Operations:** Encrypting contents of file shares directly, disrupting 
business continuity and demanding ransom payments for decryption.
- **Persistence and Shadow IT:** Creating redundant access paths or mirroring content 
to maintain long-term presence within the victim's environment.
- **Operational Disruption:** Deleting or corrupting critical files and backups 
to elevate operational risks and pressure response teams.

## Attack Flow and Methodology

The typical methodology for File Share Mounting attacks involves these steps:
- **Credential or Key Theft:** Adversaries obtain necessary Secrets, Shared Access 
Signatures (SAS), or access keys for a Storage Account, or elevate privileges to 
write and mount shares.
- **Generate/Enumerate Connection Strings:** Using their access, attackers create 
connection strings to Azure Storage File Shares, selecting NFS or SMB protocols 
as supported.
- **Mount File Shares:** The adversary mounts the target file shares to attacker-controlled 
machines or servers, treating Azure storage as a local/network drive.
- **Execute Objectives:** With direct file system access:
  - Download or exfiltrate data covertly.
  - Upload and execute ransomware, encrypt data, or sabotage backups.
  - Copy, modify, or delete content to facilitate further lateral movement or persistent threats.
- **Evasion:** These actions often evade Azure default audit logging, as connections 
to the mounted file shares are typically not logged within Azure's native monitoring 
tools by default, reducing detection opportunities.

## How the Adversary Generates the Connection String
The connection string typically contains the Storage Account name, File Share name,
and authentication tokens or keys (e.g., SAS tokens or storage account keys).

The attacker must have access to these authentication credentials, which can be 
obtained through compromise or misconfiguration.
With these credentials, the attacker constructs a connection string formatted like:

For SMB:
`\\<storage_account_name>.file.core.windows.net\<file_share_name>`
along with the storage account key or SAS token used for authentication.

For NFS:
A mount command such as
`mount -t nfs <storage_account_name>.file.core.windows.net:/<file_share_name> <local_mount_point>`.

Once mounted, the adversary can read, write, delete, or exfiltrate files directly from the 
file share as though it were a local drive.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Impact |
| Surface | Azure, Azure::Security::Entra ID, Windows, Linux, macOS, AWS::Storage, Azure::Compute::Virtual Machines, Serverless, Application Layer::HTTP |
| ATT&CK | [`T1039`](https://attack.mitre.org/techniques/T1039) Data from Network Shared Drive<br>[`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage<br>[`T1021.007`](https://attack.mitre.org/techniques/T1021/007) Remote Services: Cloud Services |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must steal Azure Storage Account keys, Shared Access Signatures (SAS), 
or Azure AD credentials that have permissions to access file shares. This could 
be through phishing, credential dumping, or leveraging misconfigurations

**Kill chain** (phase 17 of 18, stage Action on Objectives): … Collection → Exfiltration → **Impact** → Objectives

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Resource<br>Data +5"])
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
        kc11(["Privilege Escalation<br>Azure - Local Resource<br>Hijack +4"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+5"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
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
    class kc1,kc3,kc6,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Lose Capabilities | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Spoofing<br>Tampering<br>Information Disclosure<br>Elevation of privilege<br>Modify configuration | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| AWS::Storage | AWS storage services |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1021.007`](https://attack.mitre.org/techniques/T1021/007) | Remote Services: Cloud Services | Lateral Movement | *No rule* | Adversaries may log into accessible cloud services within a compromised environment using [Valid Accounts](https://attack.mitre.org/techniques/T1078) that are synchronized with or federated to on-premises user identities. |
| [`T1039`](https://attack.mitre.org/techniques/T1039) | Data from Network Shared Drive | Collection | *No rule* | Adversaries may search network shares on computers they have compromised to find files of interest. |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - File Share Mounting
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr9{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr25{{"Azure - Gather Application<br>Information"}}
        thr26{{"Azure - Gather Role<br>Information"}}
        thr33{{"Azure - Storage container<br>reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr30{{"Spearphishing Link"}}
        thr31{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr13{{"Azure - App registration<br>persistence"}}
        thr20{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr21{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr17{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr6{{"Azure - Local Resource<br>Hijack"}}
        thr12{{"Azure AD Connect abuse"}}
        thr23{{"Azure app registration -<br>privilege escalation"}}
        thr24{{"Azure - Principal<br>Impersonation"}}
        thr29{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr14{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr28{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr4{{"Azure - Valid Credentials"}}
        thr7{{"Consent phishing attack"}}
        thr11{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"Ghost logins attempts"}}
        thr22{{"MFA Bypass Techniques"}}
        thr34{{"Pass-the-cookie Attack"}}
    end
    subgraph lane8["Lateral Movement"]
        thr10{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr32{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr16{{"Azure - Hijack Entra ID<br>Applications"}}
        thr19{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane10["Impact"]
        thr1{{"Azure - File Share<br>Mounting"}}
        thr5{{"Azure - Storage Account<br>Replication"}}
    end
    thr2{{"Azure - Storage account<br>reconnaissance"}}
    thr18{{"MS 365 admin compromised<br>account"}}
    thr1 -.->|"enabled"| thr2
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr4
    thr1 <-.->|"synergize"| thr5
    thr1 <-.->|"synergize"| thr6
    thr1 -->|"precedes"| thr7
    thr2 -.->|"enabled"| thr8
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr9
    thr8 -.->|"enabled"| thr2
    thr8 -.->|"enabled"| thr4
    thr8 -.->|"enabled"| thr3
    thr8 -.->|"enabled"| thr9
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
    thr4 -->|"precedes"| thr21
    thr22 ==>|"implemented"| thr11
    thr12 -.->|"enabled"| thr4
    thr23 -->|"precedes"| thr13
    thr23 -.->|"enabled"| thr24
    thr23 -.->|"enabled"| thr4
    thr23 -.->|"enabled"| thr25
    thr24 -->|"precedes"| thr4
    thr24 -->|"precedes"| thr25
    thr22 ==>|"implemented"| thr15
    thr25 -.->|"enabled"| thr26
    thr25 -.->|"enabled"| thr9
    thr27 -.->|"enabled"| thr25
    thr26 -->|"precedes"| thr10
    thr26 -->|"precedes"| thr28
    thr26 -->|"precedes"| thr29
    thr28 -.->|"enabled"| thr26
    thr28 -.->|"enabled"| thr4
    thr30 -->|"precedes"| thr9
    thr31 -->|"precedes"| thr9
    thr11 -->|"precedes"| thr3
    thr32 -->|"precedes"| thr3
    thr5 -.->|"enabled"| thr2
    thr5 -.->|"enabled"| thr8
    thr5 -.->|"enabled"| thr33
    thr5 -->|"precedes"| thr4
    thr33 -.->|"enabled"| thr2
    thr33 -.->|"enabled"| thr4
    thr33 -.->|"enabled"| thr3
    thr33 -.->|"enabled"| thr9
    thr6 -->|"precedes"| thr3
    thr30 -->|"precedes"| thr7
    thr34 ==>|"implemented"| thr7
    thr11 -->|"precedes"| thr34
    thr22 ==>|"implemented"| thr34
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34 threat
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
| `enabled` | [Azure - Storage account reconnaissance](azure-storage-account-reconnaissance.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |
| `synergize` | [Azure - Storage Account Replication](azure-storage-account-replication.md) | support | Adversaries obtains credentials or elevated permissions (via access keys, Service Principal abuse, RBAC misconfigurations, or privilege escalation) to the victim’s storage account. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `synergize` | [Azure - Local Resource Hijack](azure-local-resource-hijack.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `precedes` | [Consent phishing attack](consent-phishing-attack.md) | sequence | User must click on a malicious link sent via email by attackers |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT702/AZT702-1/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT702/AZT702-1/) |
| Public | 2 | [https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/hunting-in-azure-subscriptions/4125875](https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/hunting-in-azure-subscriptions/4125875) |
| Public | 3 | [https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/](https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/) |
| Public | 4 | [https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d24fcc84-0e1e-41e1-8d0e-6ee9f8c6a068` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2025-09-09` |
| Modified | `2025-09-10` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
