[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Storage Account Replication

*Threat vector · `threat::1.1` · version 1 · modified 2025-09-08 · TLP:CLEAR*

The following threat vector enables adversaries to misuse Azure Storage's replication 
features for data exfiltration or to facilitate other attacks with significant business impact.

## Example Attack Scenario

An attacker compromises access to a victim's Azure Storage account, obtaining enough 
permissions to configure **object replication**. The attacker then creates their 
own storage account in a different Azure tenant or region and establishes a replication 
policy from the victim's storage. As a result, sensitive or operational data is 
asynchronously and automatically copied from the victim’s container to the attacker's 
environment—potentially outside tenant or even cross-cloud provider lines—without 
further interaction. The attacker can now access the replicated content at will, 
maintaining persistence and visibility even if their original access to the victim 
account is revoked.

## Attack Goals and Impact

- **Exfiltration**: The primary goal is the **covert exfiltration of data**—potentially 
at massive scale and with minimum detection, because the process leverages legitimate 
replication mechanisms.
- **Persistence and Stealth**: By using cross-region or cross-tenant replication, 
an attacker ensures ongoing access to copied data even after being discovered and 
evicted from the original environment.
- **Evasion and Regulatory Breach**: Since Azure Storage object replication can 
occur across geographical boundaries, this attack can make detection harder and 
may also result in regulatory compliance violations (e.g., unauthorized cross-border 
data transfers).
- **Potential for Secondary Impact**: With replicated data, attackers may enable 
ransomware (encrypting or destroying primary data, but retaining a copy elsewhere), 
enable further attacks by gleaning credentials or configuration details from exfiltrated 
files, or deliver **malware** to victim environments using inbound replication.

## Attack Flow and Methodology

1. The adversary enumerates storage resources, searches for containers of interest, 
and assesses the feasibility of replication configuration.
2. Using their access, the attacker creates an **object replication policy** from 
victim storage to a destination account they control, potentially in a different 
geographic region or Azure tenant.
    - Outbound replication exfiltrates data; inbound can inject payloads.
    - Cross-tenant replication may currently require explicit configuration, and 
    new Azure defaults restrict this, but legacy or misconfigured accounts remain vulnerable.
3. Replication occurs asynchronously, repeatedly syncing new or changed objects. 
The attacker harvests data from their own account, separate from the victim’s monitoring 
and controls, thus bypassing many detection points.
4. Depending on their goal, the attacker may leave replication running for long-term 
persistence or attempt to erase traces from the victim environment.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Impact |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Application Layer::HTTP |
| Actors | Storm-0501 |
| ATT&CK | [`T1567.002`](https://attack.mitre.org/techniques/T1567/002) Exfiltration Over Web Service: Exfiltration to Cloud Storage<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries obtains credentials or elevated permissions (via access keys, Service 
Principal abuse, RBAC misconfigurations, or privilege escalation) to the victim’s 
storage account.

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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Repudiation<br>Tampering | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Storm-0501 | `misp::f6a60403-4bcc-4fc6-ac07-abb913c1f080` | misp | Storm-0501 is a financially motivated cybercriminal group that has been active since 2021, initially targeting US school districts with the Sabbath ransomware and later transitioning to a RaaS model deploying various ransomware strains… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |
| [`T1567.002`](https://attack.mitre.org/techniques/T1567/002) | Exfiltration Over Web Service: Exfiltration to Cloud Storage | Exfiltration | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may exfiltrate data to a cloud storage service rather than over their primary command and control channel. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Storage Account Replication
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr5{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr9{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr25{{"Azure - Gather Application<br>Information"}}
        thr26{{"Azure - Gather Role<br>Information"}}
        thr34{{"Azure - Storage container<br>reconnaissance"}}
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
        thr3{{"Azure - Local Resource<br>Hijack"}}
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
        thr6{{"Azure - Valid Credentials"}}
        thr7{{"Consent phishing attack"}}
        thr11{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"Ghost logins attempts"}}
        thr22{{"MFA Bypass Techniques"}}
        thr33{{"Pass-the-cookie Attack"}}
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
        thr1{{"Azure - Storage Account<br>Replication"}}
        thr2{{"Azure - File Share<br>Mounting"}}
    end
    thr4{{"Azure - Storage account<br>reconnaissance"}}
    thr18{{"MS 365 admin compromised<br>account"}}
    thr2 <-.->|"synergize"| thr1
    thr2 <-.->|"synergize"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -->|"precedes"| thr7
    thr4 -.->|"enabled"| thr8
    thr4 -.->|"enabled"| thr6
    thr4 -.->|"enabled"| thr5
    thr4 -.->|"enabled"| thr9
    thr8 -.->|"enabled"| thr4
    thr8 -.->|"enabled"| thr6
    thr8 -.->|"enabled"| thr5
    thr8 -.->|"enabled"| thr9
    thr6 -->|"precedes"| thr10
    thr6 -->|"precedes"| thr11
    thr6 -->|"precedes"| thr12
    thr6 -->|"precedes"| thr13
    thr6 -->|"precedes"| thr14
    thr6 -->|"precedes"| thr15
    thr6 -->|"precedes"| thr16
    thr6 -->|"precedes"| thr17
    thr6 -->|"precedes"| thr18
    thr6 -->|"precedes"| thr19
    thr6 -->|"precedes"| thr20
    thr6 -->|"precedes"| thr21
    thr22 ==>|"implemented"| thr11
    thr12 -.->|"enabled"| thr6
    thr23 -->|"precedes"| thr13
    thr23 -.->|"enabled"| thr24
    thr23 -.->|"enabled"| thr6
    thr23 -.->|"enabled"| thr25
    thr24 -->|"precedes"| thr6
    thr24 -->|"precedes"| thr25
    thr22 ==>|"implemented"| thr15
    thr25 -.->|"enabled"| thr26
    thr25 -.->|"enabled"| thr9
    thr27 -.->|"enabled"| thr25
    thr26 -->|"precedes"| thr10
    thr26 -->|"precedes"| thr28
    thr26 -->|"precedes"| thr29
    thr28 -.->|"enabled"| thr26
    thr28 -.->|"enabled"| thr6
    thr30 -->|"precedes"| thr9
    thr31 -->|"precedes"| thr9
    thr11 -->|"precedes"| thr5
    thr32 -->|"precedes"| thr5
    thr3 -->|"precedes"| thr5
    thr30 -->|"precedes"| thr7
    thr33 ==>|"implemented"| thr7
    thr11 -->|"precedes"| thr33
    thr22 ==>|"implemented"| thr33
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr8
    thr1 -.->|"enabled"| thr34
    thr1 -->|"precedes"| thr6
    thr34 -.->|"enabled"| thr4
    thr34 -.->|"enabled"| thr6
    thr34 -.->|"enabled"| thr5
    thr34 -.->|"enabled"| thr9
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
| `enabled` | [Azure - Storage account reconnaissance](azure-storage-account-reconnaissance.md) | support | Adversaries need to scan and discover publicly accessible storage containers by guessing or enumerating storage account and container names. |
| `precedes` | [Azure - Valid Credentials](azure-valid-credentials.md) | sequence | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Storage Blobs Reconnaissance](azure-storage-blobs-reconnaissance.md) | support | Adversaries must have knowledge about the strucuture of Azure Blob Storage and naming conventions, and basic enumeration tools or scripts to carry out reconnaissance-especially when misconfigurations or public access are present. |
| `enabled` | [Azure - Storage container reconnaissance](azure-storage-container-reconnaissance.md) | support | Adversaries need to enumerate and discover publicly accessible or misconfigured Azure storage containers by scanning for storage account names and container names, often using automated tools or scripts, to identify open containers that may expose sensitive data. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT703/AZT703-1/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT703/AZT703-1/) |
| Public | 2 | [https://www.microsoft.com/en-us/security/blog/2023/09/07/cloud-storage-security-whats-new-in-the-threat-matrix/](https://www.microsoft.com/en-us/security/blog/2023/09/07/cloud-storage-security-whats-new-in-the-threat-matrix/) |
| Public | 3 | [https://learn.microsoft.com/en-us/azure/storage/blobs/object-replication-overview](https://learn.microsoft.com/en-us/azure/storage/blobs/object-replication-overview) |
| Public | 4 | [https://www.modepush.com/blog/highway-blobbery-data-theft-using-azure-storage-explorer](https://www.modepush.com/blog/highway-blobbery-data-theft-using-azure-storage-explorer) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `942ed69c-700a-469a-9591-07b87815a909` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2025-09-08` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
