[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Storage account reconnaissance

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-08 · TLP:CLEAR*

Azure storage account reconnaissance refers to the initial phase of cyberattacks 
where adversaries gather information about target storage accounts to identify vulnerabilities 
and plan subsequent attacks. This threat vector is critical as it enables attackers 
to map out potential entry points and weak configurations in cloud storage environments.

### Techniques and Methods  
**Storage account discovery**:  
- Attackers use methods like DNS reconnaissance (e.g., searching `*.blob.core.windows.net` subdomains) 
and brute-forcing account names to identify active Azure storage accounts.  
- Publicly available tools such as **Microburst** and **BlobHunter** automate the 
enumeration of storage accounts and containers.  

**Public container/blob enumeration**:  
- Adversaries exploit misconfigured public access settings (e.g., containers set to "container" or "blob" access levels) 
to list and access sensitive data without authentication.  
- Techniques include analyzing DNS records, web page source code, and cloud metadata 
for storage account URLs.  

### Attack Implications  
Successful reconnaissance can lead to:  
1. **Data exposure**: Identification of publicly accessible containers with sensitive data.  
2. **Lateral movement**: Discovery of storage accounts linked to higher-privileged 
resources (e.g., Azure Functions) for token theft and privilege escalation.  
3. **Malware distribution**: Mapping storage accounts used for hosting malicious 
content via features like static websites.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Azure, Azure::Security::Entra ID, Azure::Storage::Blob Storage, AWS::Storage, Application Layer::HTTP, Serverless, Web Servers |
| ATT&CK | [`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need to scan and discover publicly accessible storage containers by 
guessing or enumerating storage account and container names.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Tampering<br>Denial of Service | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action attempting to deny access to valid users, such as by making a web server temporarily unavailable or unusable. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Azure::Storage::Blob Storage | Azure Blob Storage (object storage) |
| AWS::Storage | AWS storage services |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Web Servers | HTTP servers and reverse proxies |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Storage account reconnaissance
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr9{{"Azure - Storage container<br>reconnaissance"}}
        thr10{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr12{{"Azure - Key Vault<br>reconnaissance"}}
        thr30{{"Azure - Gather Application<br>Information"}}
        thr31{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr35{{"Spearphishing Link"}}
        thr36{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr13{{"Azure - Key Vault<br>persistence"}}
        thr19{{"Azure - App registration<br>persistence"}}
        thr26{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr27{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr23{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr6{{"Azure - Local Resource<br>Hijack"}}
        thr18{{"Azure AD Connect abuse"}}
        thr28{{"Azure app registration -<br>privilege escalation"}}
        thr29{{"Azure - Principal<br>Impersonation"}}
        thr34{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr20{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr33{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr4{{"Azure - Valid Credentials"}}
        thr7{{"Consent phishing attack"}}
        thr11{{"Resource Secret Reveal in<br>Azure"}}
        thr14{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr16{{"MFA Bypass Techniques"}}
        thr21{{"Ghost logins attempts"}}
        thr37{{"Pass-the-cookie Attack"}}
    end
    subgraph lane8["Lateral Movement"]
        thr15{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr17{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr32{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr22{{"Azure - Hijack Entra ID<br>Applications"}}
        thr25{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane10["Impact"]
        thr2{{"Azure - File Share<br>Mounting"}}
        thr5{{"Azure - Storage Account<br>Replication"}}
    end
    thr1{{"Azure - Storage account<br>reconnaissance"}}
    thr24{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 <-.->|"synergize"| thr5
    thr2 <-.->|"synergize"| thr6
    thr2 -->|"precedes"| thr7
    thr5 -.->|"enabled"| thr1
    thr5 -.->|"enabled"| thr8
    thr5 -.->|"enabled"| thr9
    thr5 -->|"precedes"| thr4
    thr8 -.->|"enabled"| thr1
    thr8 -.->|"enabled"| thr4
    thr8 -.->|"enabled"| thr3
    thr8 -.->|"enabled"| thr10
    thr9 -.->|"enabled"| thr1
    thr9 -.->|"enabled"| thr4
    thr9 -.->|"enabled"| thr3
    thr9 -.->|"enabled"| thr10
    thr11 ==>|"implemented"| thr1
    thr11 ==>|"implemented"| thr3
    thr11 ==>|"implemented"| thr12
    thr11 -.->|"enabled"| thr4
    thr11 <-.->|"synergize"| thr13
    thr14 -->|"precedes"| thr3
    thr15 -->|"precedes"| thr3
    thr16 ==>|"implemented"| thr14
    thr4 -->|"precedes"| thr17
    thr4 -->|"precedes"| thr14
    thr4 -->|"precedes"| thr18
    thr4 -->|"precedes"| thr19
    thr4 -->|"precedes"| thr20
    thr4 -->|"precedes"| thr21
    thr4 -->|"precedes"| thr22
    thr4 -->|"precedes"| thr23
    thr4 -->|"precedes"| thr24
    thr4 -->|"precedes"| thr25
    thr4 -->|"precedes"| thr26
    thr4 -->|"precedes"| thr27
    thr18 -.->|"enabled"| thr4
    thr28 -->|"precedes"| thr19
    thr28 -.->|"enabled"| thr29
    thr28 -.->|"enabled"| thr4
    thr28 -.->|"enabled"| thr30
    thr29 -->|"precedes"| thr4
    thr29 -->|"precedes"| thr30
    thr16 ==>|"implemented"| thr21
    thr30 -.->|"enabled"| thr31
    thr30 -.->|"enabled"| thr10
    thr32 -.->|"enabled"| thr30
    thr31 -->|"precedes"| thr17
    thr31 -->|"precedes"| thr33
    thr31 -->|"precedes"| thr34
    thr33 -.->|"enabled"| thr31
    thr33 -.->|"enabled"| thr4
    thr35 -->|"precedes"| thr10
    thr36 -->|"precedes"| thr10
    thr6 -->|"precedes"| thr3
    thr35 -->|"precedes"| thr7
    thr37 ==>|"implemented"| thr7
    thr14 -->|"precedes"| thr37
    thr16 ==>|"implemented"| thr37
    thr13 ==>|"implemented"| thr12
    thr12 -.->|"enabled"| thr4
    thr12 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr8
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr10
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37 threat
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
| `enabled` | [Azure - Storage Blobs Reconnaissance](azure-storage-blobs-reconnaissance.md) | support | Adversaries must have knowledge about the strucuture of Azure Blob Storage and naming conventions, and basic enumeration tools or scripts to carry out reconnaissance, especially when misconfigurations or public access are present. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/](https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/) |
| Public | 2 | [https://www.microsoft.com/en-us/security/blog/2023/09/07/cloud-storage-security-whats-new-in-the-threat-matrix/](https://www.microsoft.com/en-us/security/blog/2023/09/07/cloud-storage-security-whats-new-in-the-threat-matrix/) |
| Public | 3 | [https://www.bdosecurity.de/en-gb/insights/security-column/cloud-hacking-the-azure-cyber-kill-chain-part-1](https://www.bdosecurity.de/en-gb/insights/security-column/cloud-hacking-the-azure-cyber-kill-chain-part-1) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `53f4e2f0-7d11-4629-bb26-905993a589db` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2025-05-28` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
