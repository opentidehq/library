[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Storage Blobs Reconnaissance

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-08 · TLP:CLEAR*

Reconnaissance targeting Azure Storage Blobs involves gathering intelligence to identify
exposed storage accounts, containers, and blobs-often without authentication or detection.
Azure’s predictable URL structure, common naming conventions, and potential for
misconfiguration make it a prime target for such activities.

### Discovery of Storage Accounts

- **DNS and Subdomain Enumeration:**  
Each Azure Storage account is accessible via a unique subdomain
(e.g., `yourstorageaccount.blob.core.windows.net`).   
Attackers use DNS enumeration tools (like `dnscan`) and wordlists to guess or 
discover valid storage account names. They often use company names, abbreviations, 
or product names as starting points.

- **Search Engine Dorking:**  
Publicly accessible blobs and containers may be indexed by search engines. Attackers 
leverage advanced search queries (Google dorking), such as `site:*.blob.core.windows.net`, 
to find open blob storage accounts and even specific file types (e.g., `.csv`, `.xlsx`) 
or keywords like `"password"`.

### Enumeration of Containers and Blobs

- **URL Pattern Guessing:**  
Azure Blob Storage uses predictable URL patterns for containers and blobs. Attackers 
automate requests to likely container names (e.g., `backups`, `images`, `prod`) 
and blob names, increasing the odds of finding exposed data.

- **Automated Scanning Tools:**  
Tools like MicroBurst, goblob, and custom scripts are used to automate the enumeration 
of storage accounts, containers, and blobs. These tools can quickly test thousands 
of possible names, scaling up the reconnaissance process.

- **Custom Wordlists:**  
Attackers may build custom dictionaries based on the target’s business, products, 
or previously leaked information to improve the accuracy of their enumeration efforts.

### Analysis of Exposed Data and Metadata

- **Monitoring Access Patterns:**  
By analyzing metadata (timestamps, blob sizes, file types), attackers can infer 
which blobs or containers are most likely to contain sensitive or valuable information.

- **Chaining Exposures:**  
If attackers find an exposed blob, they may discover references within the files 
themselves (e.g., database connection strings, links to other storage accounts), 
allowing them to recursively enumerate and compromise further resources.

### Tenant and Service Enumeration

- **Azure Tenant Discovery:**  
Attackers can leverage known company domains or public APIs to enumerate Azure tenants 
and services, including blob storage endpoints. Tools like MicroBurst and AADInternals 
automate the discovery of tenant IDs and service endpoints, providing additional 
reconnaissance data.

### Reconnaissance Characteristics

- **Silent and Non-Intrusive:**  
Most reconnaissance activities are passive and do not require authentication, making 
them difficult to detect until exploitation occurs.

- **Scalable and Automated:**  
Attackers can automate the entire process, rapidly scanning large numbers of potential 
storage accounts and containers.

### Real-World Impact

- **Sensitive Data Exposure:**  
Even a single misconfigured blob can expose sensitive data, credentials, or internal 
documentation, which can be leveraged for further attacks.

- **Pivoting and Lateral Movement:**  
Exposed blobs may contain information that allows attackers to pivot to other services 
or escalate their access within the target environment.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Web Servers, Application Layer::HTTP, Container Runtime::Docker, Azure::Compute::Virtual Machines |
| ATT&CK | [`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage<br>[`T1552`](https://attack.mitre.org/techniques/T1552) Unsecured Credentials<br>[`T1619`](https://attack.mitre.org/techniques/T1619) Cloud Storage Object Discovery<br>[`T1567`](https://attack.mitre.org/techniques/T1567) Exfiltration Over Web Service<br>[`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must have knowledge about the strucuture of
Azure Blob Storage and naming conventions, and basic
enumeration tools or scripts to carry out 
reconnaissance-especially when misconfigurations or
public access are present.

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
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+5"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - Soft-Delete<br>Recovery +2"])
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
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Tampering<br>Spoofing | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Container Runtime::Docker | Docker Engine container runtime |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1552`](https://attack.mitre.org/techniques/T1552) | Unsecured Credentials | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search compromised systems to find and obtain insecurely stored credentials. |
| [`T1619`](https://attack.mitre.org/techniques/T1619) | Cloud Storage Object Discovery | Discovery | *No rule* | Adversaries may enumerate objects in cloud storage infrastructure. |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |
| [`T1567`](https://attack.mitre.org/techniques/T1567) | Exfiltration Over Web Service | Exfiltration | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may use an existing, legitimate external Web service to exfiltrate data rather than their primary command and control channel. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Storage Blobs Reconnaissance
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr3{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr4{{"Azure - Gather Resource<br>Data"}}
        thr5{{"Azure - Gather Victim Data"}}
        thr6{{"Azure - Key Vault<br>reconnaissance"}}
        thr7{{"Azure - Storage container<br>reconnaissance"}}
        thr32{{"Azure - Gather Application<br>Information"}}
        thr33{{"Azure - Gather Role<br>Information"}}
        thr37{{"Azure - Gather User<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr13{{"Spearphishing Link"}}
        thr14{{"Spearphishing Attachment"}}
        thr39{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr41{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr40{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr18{{"Azure - Key Vault<br>persistence"}}
        thr21{{"Azure - App registration<br>persistence"}}
        thr28{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr29{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr25{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr20{{"Azure AD Connect abuse"}}
        thr30{{"Azure app registration -<br>privilege escalation"}}
        thr31{{"Azure - Principal<br>Impersonation"}}
        thr36{{"Cloud IAM role assumption"}}
        thr38{{"Azure - Elevated Access<br>Toggle"}}
    end
    subgraph lane7["Execution"]
        thr22{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr35{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr10{{"Resource Secret Reveal in<br>Azure"}}
        thr15{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr17{{"MFA Bypass Techniques"}}
        thr23{{"Ghost logins attempts"}}
        thr42{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr16{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr19{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr34{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr24{{"Azure - Hijack Entra ID<br>Applications"}}
        thr27{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr2{{"Azure - Soft-Delete<br>Recovery"}}
        thr9{{"Azure - Backup Delete"}}
        thr12{{"Azure - Storage Account<br>Replication"}}
    end
    thr11{{"Azure - Storage account<br>reconnaissance"}}
    thr26{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -.->|"enabled"| thr7
    thr2 ==>|"implemented"| thr8
    thr2 <-.->|"synergize"| thr9
    thr10 -.->|"enabled"| thr2
    thr11 -.->|"enabled"| thr1
    thr11 -.->|"enabled"| thr8
    thr11 -.->|"enabled"| thr4
    thr11 -.->|"enabled"| thr3
    thr12 -.->|"enabled"| thr1
    thr12 -.->|"enabled"| thr11
    thr12 -.->|"enabled"| thr7
    thr12 -->|"precedes"| thr8
    thr13 -->|"precedes"| thr3
    thr14 -->|"precedes"| thr3
    thr15 -->|"precedes"| thr4
    thr16 -->|"precedes"| thr4
    thr17 ==>|"implemented"| thr15
    thr5 -->|"precedes"| thr14
    thr5 -->|"precedes"| thr13
    thr18 ==>|"implemented"| thr6
    thr6 -.->|"enabled"| thr8
    thr6 -.->|"enabled"| thr4
    thr8 -->|"precedes"| thr19
    thr8 -->|"precedes"| thr15
    thr8 -->|"precedes"| thr20
    thr8 -->|"precedes"| thr21
    thr8 -->|"precedes"| thr22
    thr8 -->|"precedes"| thr23
    thr8 -->|"precedes"| thr24
    thr8 -->|"precedes"| thr25
    thr8 -->|"precedes"| thr26
    thr8 -->|"precedes"| thr27
    thr8 -->|"precedes"| thr28
    thr8 -->|"precedes"| thr29
    thr20 -.->|"enabled"| thr8
    thr30 -->|"precedes"| thr21
    thr30 -.->|"enabled"| thr31
    thr30 -.->|"enabled"| thr8
    thr30 -.->|"enabled"| thr32
    thr31 -->|"precedes"| thr8
    thr31 -->|"precedes"| thr32
    thr17 ==>|"implemented"| thr23
    thr32 -.->|"enabled"| thr33
    thr32 -.->|"enabled"| thr3
    thr34 -.->|"enabled"| thr32
    thr33 -->|"precedes"| thr19
    thr33 -->|"precedes"| thr35
    thr33 -->|"precedes"| thr36
    thr35 -.->|"enabled"| thr33
    thr35 -.->|"enabled"| thr8
    thr7 -.->|"enabled"| thr11
    thr7 -.->|"enabled"| thr8
    thr7 -.->|"enabled"| thr4
    thr7 -.->|"enabled"| thr3
    thr9 -.->|"enabled"| thr4
    thr9 -.->|"enabled"| thr33
    thr9 -.->|"enabled"| thr37
    thr9 -.->|"enabled"| thr38
    thr39 -->|"precedes"| thr37
    thr40 -->|"precedes"| thr37
    thr41 -->|"precedes"| thr37
    thr14 ==>|"implemented"| thr39
    thr40 -->|"precedes"| thr13
    thr40 -->|"precedes"| thr14
    thr40 -->|"precedes"| thr42
    thr17 ==>|"implemented"| thr42
    thr37 -->|"precedes"| thr38
    thr8 -->|"precedes"| thr38
    thr38 -->|"precedes"| thr21
    thr38 -->|"precedes"| thr18
    thr10 ==>|"implemented"| thr4
    thr10 ==>|"implemented"| thr11
    thr10 ==>|"implemented"| thr6
    thr10 -.->|"enabled"| thr8
    thr10 <-.->|"synergize"| thr18
    thr1 -.->|"enabled"| thr11
    thr1 -.->|"enabled"| thr8
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41,thr42 threat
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
| `enabled` | [Azure - Storage account reconnaissance](azure-storage-account-reconnaissance.md) | support | Adversaries need to scan and discover publicly accessible storage containers by guessing or enumerating storage account and container names. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://learn.microsoft.com/en-us/azure/well-architected/service-guides/azure-blob-storage](https://learn.microsoft.com/en-us/azure/well-architected/service-guides/azure-blob-storage) |
| Public | 2 | [https://www.netspi.com/blog/technical-blog/cloud-pentesting/anonymously-enumerating-azure-file-resources/](https://www.netspi.com/blog/technical-blog/cloud-pentesting/anonymously-enumerating-azure-file-resources/) |
| Public | 3 | [https://techcommunity.microsoft.com/blog/microsoftdefendercloudblog/protect-your-storage-resources-against-blob-hunting/3735238](https://techcommunity.microsoft.com/blog/microsoftdefendercloudblog/protect-your-storage-resources-against-blob-hunting/3735238) |
| Public | 4 | [https://www.inversecos.com/2022/01/how-to-detect-and-compromise-azure.html](https://www.inversecos.com/2022/01/how-to-detect-and-compromise-azure.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `41f57a57-1ed6-407e-bb70-a0f6ab52af10` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2025-05-07` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
