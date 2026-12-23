[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Storage blobs data collection

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-08 · TLP:CLEAR*

The threat vector refers to techniques used by attackers to discover, enumerate, 
and exfiltrate data from Azure Blob Storage containers, often due to misconfigurations 
that allow unauthorized or public access to sensitive data. This is commonly known 
as "blob hunting" and is a significant risk for organizations using cloud storage.

## Attack Techniques

### 1. Blob Hunting and Enumeration

- **Blob Hunting**: Attackers attempt to discover Azure storage accounts, containers, 
and blobs by guessing or brute-forcing names, leveraging predictable naming conventions, 
or using automated tools such as MicroBurst and BlobHunter.
- **Enumeration Process**:
  - **Storage Account Discovery**: Attackers identify potential storage account 
  names, often using subdomain enumeration or company naming conventions (e.g., `companyname.blob.core.windows.net`).
  - **Container Enumeration**: Once the account is found, attackers guess or enumerate 
  container names, which are often generic (e.g., "images", "backups").
  - **Blob Listing**: If a container allows anonymous access, attackers can list 
  and access all blobs within it, potentially exposing sensitive files.

### 2. Exploiting Misconfigurations

- **Public Access Settings**:
  - **Private Access**: Only authorized users can access data (most secure).
  - **Blob Access**: Anyone with the blob URL can access the data, but cannot list 
  all blobs.
  - **Container Access**: Anyone can list and access all blobs in the container, 
  if they know the container name.
- Attackers exploit misconfigurations where containers are set to "Blob" or "Container" 
access, allowing unauthorized data collection.

### 3. Automated Tools

- **BlobHunter**: Scans Azure blob storage for publicly accessible blobs and reports 
misconfigured containers.
- **MicroBurst**: Automates enumeration and brute-forcing of storage account and 
container names.
- **Legitimate Tools Misused**: Tools like Azure Storage Explorer and AzCopy can 
be used by attackers for bulk data exfiltration if credentials or access are compromised.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Collection |
| Surface | Azure::Storage::Blob Storage, Azure, AWS::Storage |
| ATT&CK | [`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage<br>[`T1119`](https://attack.mitre.org/techniques/T1119) Automated Collection<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need access to enumeration tools and a misconfigured Azure Blob Storage 
environment with public access enabled.

**Kill chain** (phase 15 of 18, stage Action on Objectives): … Credential Access → Lateral Movement → **Collection** → Exfiltration → Impact …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Resource<br>Data +3"])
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
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>this threat"])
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
    class kc15 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc15 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc12,kc13,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Information Disclosure<br>Tampering<br>Infrastructure Compromise | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| Azure::Storage::Blob Storage | Azure Blob Storage (object storage) |
| Azure | Microsoft Azure cloud platform |
| AWS::Storage | AWS storage services |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1119`](https://attack.mitre.org/techniques/T1119) | Automated Collection | Collection | *No rule* | Once established within a system or network, an adversary may use automated techniques for collecting internal data. |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Storage blobs data collection
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr4{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr20{{"Azure - Gather Application<br>Information"}}
        thr21{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr25{{"Spearphishing Link"}}
        thr26{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr8{{"Azure - App registration<br>persistence"}}
        thr15{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr16{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr12{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr7{{"Azure AD Connect abuse"}}
        thr18{{"Azure app registration -<br>privilege escalation"}}
        thr19{{"Azure - Principal<br>Impersonation"}}
        thr24{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr9{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr23{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr2{{"Azure - Valid Credentials"}}
        thr6{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr10{{"Ghost logins attempts"}}
        thr17{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr5{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr22{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr27{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr1{{"Azure - Storage blobs data<br>collection"}}
        thr11{{"Azure - Hijack Entra ID<br>Applications"}}
        thr14{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr13{{"MS 365 admin compromised<br>account"}}
    thr1 -.->|"enabled"| thr2
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr4
    thr2 -->|"precedes"| thr5
    thr2 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr7
    thr2 -->|"precedes"| thr8
    thr2 -->|"precedes"| thr9
    thr2 -->|"precedes"| thr10
    thr2 -->|"precedes"| thr11
    thr2 -->|"precedes"| thr12
    thr2 -->|"precedes"| thr13
    thr2 -->|"precedes"| thr14
    thr2 -->|"precedes"| thr15
    thr2 -->|"precedes"| thr16
    thr17 ==>|"implemented"| thr6
    thr7 -.->|"enabled"| thr2
    thr18 -->|"precedes"| thr8
    thr18 -.->|"enabled"| thr19
    thr18 -.->|"enabled"| thr2
    thr18 -.->|"enabled"| thr20
    thr19 -->|"precedes"| thr2
    thr19 -->|"precedes"| thr20
    thr17 ==>|"implemented"| thr10
    thr20 -.->|"enabled"| thr21
    thr20 -.->|"enabled"| thr4
    thr22 -.->|"enabled"| thr20
    thr21 -->|"precedes"| thr5
    thr21 -->|"precedes"| thr23
    thr21 -->|"precedes"| thr24
    thr23 -.->|"enabled"| thr21
    thr23 -.->|"enabled"| thr2
    thr25 -->|"precedes"| thr4
    thr26 -->|"precedes"| thr4
    thr6 -->|"precedes"| thr3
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
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://techcommunity.microsoft.com/blog/microsoftdefendercloudblog/protect-your-storage-resources-against-blob-hunting/3735238](https://techcommunity.microsoft.com/blog/microsoftdefendercloudblog/protect-your-storage-resources-against-blob-hunting/3735238) |
| Public | 2 | [https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/](https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/) |
| Public | 3 | [https://wizardcyber.com/azure-blob-storage-navigating-misconfiguration-risks/](https://wizardcyber.com/azure-blob-storage-navigating-misconfiguration-risks/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `c856d1b5-b351-49ad-b8f4-8ab9720ba510` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2025-06-17` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
