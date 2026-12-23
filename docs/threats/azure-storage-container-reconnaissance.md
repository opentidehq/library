[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Storage container reconnaissance

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-08 · TLP:CLEAR*

Azure storage container reconnaissance is a threat vector involving adversaries 
actively or passively gathering information about Azure Storage accounts and their 
containers to identify potential targets for further exploitation. This reconnaissance 
phase is critical for attackers to map the attack surface, discover misconfigurations, 
and locate storage resources that may be exposed or contain sensitive data.

## Key Techniques Used in Azure Storage Container Reconnaissance

- **Storage Account Discovery**: Attackers enumerate Azure Storage account names 
to find active accounts. Techniques include:
  - Using search engine dorks (e.g., `site:*.blob.core.windows.net`)
  - Brute-force enumeration of account names
  - Leveraging public scanning tools such as Microburst and BlobHunter
  - Crawling for storage endpoints referenced in public websites or code repositories

- **Public Container Discovery**: Once a storage account is identified, attackers 
enumerate container names within that account. They attempt to:
  - List container names by guessing or brute-forcing
  - Use scripts or automated tools to scan for containers with public or misconfigured access

- **DNS/Passive DNS Enumeration**: Attackers query DNS records or use passive DNS 
databases to identify valid Azure Storage account names in the wild. This can reveal 
storage endpoints that may not be directly linked from public sources.

- **Victim-Owned Website Analysis**: Attackers analyze a target’s own websites for 
references or direct links to Azure Storage containers, which can reveal storage 
account URLs and access patterns.

## Tools and Methods

- **Automated Scanning Tools**: Tools like Microburst and BlobHunter automate the 
process of discovering storage accounts and containers by scanning for open or misconfigured 
resources.
- **Scripting and Brute-Force**: Custom scripts may be used to guess container names 
or enumerate access permissions.
- **Search Engine Indexing**: Attackers use indexed URLs from search engines to 
find publicly accessible containers.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Web Servers, Application Layer::HTTP |
| ATT&CK | [`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage<br>[`T1087.004`](https://attack.mitre.org/techniques/T1087/004) Account Discovery: Cloud Account<br>[`T1046`](https://attack.mitre.org/techniques/T1046) Network Service Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need to enumerate and discover publicly accessible or misconfigured 
Azure storage containers by scanning for storage account names and container names, 
often using automated tools or scripts, to identify open containers that may expose 
sensitive data.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Malicious container image<br>deployed +4"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Persistence with Azure<br>Automanage Machine<br>Configuration +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Cloud IAM role assumption<br>+4"])
        kc12(["Execution<br>Azure - Virtual Machine<br>Scripting +2"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+5"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - SAS URI Generation<br>+3"])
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
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Business disruption |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Spoofing | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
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

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1046`](https://attack.mitre.org/techniques/T1046) | Network Service Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. |
| [`T1087.004`](https://attack.mitre.org/techniques/T1087/004) | Account Discovery: Cloud Account | Discovery | *No rule* | Adversaries may attempt to get a listing of cloud accounts. |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Storage container reconnaissance
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Storage container<br>reconnaissance"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr6{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr7{{"Azure - Gather Victim Data"}}
        thr8{{"Azure - Key Vault<br>reconnaissance"}}
        thr9{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr18{{"Azure - Gather Role<br>Information"}}
        thr36{{"Azure - Gather Application<br>Information"}}
        thr41{{"Azure - Gather User<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr22{{"Malicious container image<br>deployed"}}
        thr38{{"Spearphishing Link"}}
        thr39{{"Spearphishing Attachment"}}
        thr43{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr45{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr44{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr20{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr26{{"Azure - App registration<br>persistence"}}
        thr33{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr40{{"Azure - Key Vault<br>persistence"}}
    end
    subgraph lane5["Command & Control"]
        thr30{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr24{{"Cloud IAM role assumption"}}
        thr25{{"Azure AD Connect abuse"}}
        thr34{{"Azure app registration -<br>privilege escalation"}}
        thr35{{"Azure - Principal<br>Impersonation"}}
        thr42{{"Azure - Elevated Access<br>Toggle"}}
    end
    subgraph lane7["Execution"]
        thr4{{"Azure - Virtual Machine<br>Scripting"}}
        thr19{{"Code execution via custom<br>script extensions in Azure"}}
        thr27{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr10{{"Azure - Valid Credentials"}}
        thr12{{"Resource Secret Reveal in<br>Azure"}}
        thr15{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr17{{"MFA Bypass Techniques"}}
        thr28{{"Ghost logins attempts"}}
        thr46{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr16{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr23{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr37{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr29{{"Azure - Hijack Entra ID<br>Applications"}}
        thr32{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr2{{"Azure - SAS URI Generation"}}
        thr5{{"Azure - Soft-Delete<br>Recovery"}}
        thr11{{"Azure - Backup Delete"}}
        thr13{{"Azure - Storage Account<br>Replication"}}
    end
    thr14{{"Azure - Storage account<br>reconnaissance"}}
    thr21{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr31{{"MS 365 admin compromised<br>account"}}
    thr2 ==>|"implemented"| thr1
    thr2 ==>|"implemented"| thr3
    thr2 -.->|"enabled"| thr4
    thr5 -.->|"enabled"| thr1
    thr5 -.->|"enabled"| thr6
    thr5 -.->|"enabled"| thr3
    thr5 -.->|"enabled"| thr7
    thr5 -.->|"enabled"| thr8
    thr5 -.->|"enabled"| thr9
    thr5 ==>|"implemented"| thr10
    thr5 <-.->|"synergize"| thr11
    thr12 -.->|"enabled"| thr5
    thr13 -.->|"enabled"| thr1
    thr13 -.->|"enabled"| thr14
    thr13 -.->|"enabled"| thr9
    thr13 -->|"precedes"| thr10
    thr15 -->|"precedes"| thr3
    thr16 -->|"precedes"| thr3
    thr17 ==>|"implemented"| thr15
    thr18 -->|"precedes"| thr4
    thr3 -->|"precedes"| thr4
    thr10 -->|"precedes"| thr4
    thr4 -->|"precedes"| thr19
    thr4 -->|"precedes"| thr20
    thr4 -->|"precedes"| thr21
    thr4 -->|"precedes"| thr22
    thr18 -->|"precedes"| thr23
    thr18 -->|"precedes"| thr19
    thr18 -->|"precedes"| thr24
    thr19 -.->|"enabled"| thr18
    thr19 -.->|"enabled"| thr10
    thr10 -->|"precedes"| thr23
    thr10 -->|"precedes"| thr15
    thr10 -->|"precedes"| thr25
    thr10 -->|"precedes"| thr26
    thr10 -->|"precedes"| thr27
    thr10 -->|"precedes"| thr28
    thr10 -->|"precedes"| thr29
    thr10 -->|"precedes"| thr30
    thr10 -->|"precedes"| thr31
    thr10 -->|"precedes"| thr32
    thr10 -->|"precedes"| thr33
    thr10 -->|"precedes"| thr20
    thr25 -.->|"enabled"| thr10
    thr34 -->|"precedes"| thr26
    thr34 -.->|"enabled"| thr35
    thr34 -.->|"enabled"| thr10
    thr34 -.->|"enabled"| thr36
    thr35 -->|"precedes"| thr10
    thr35 -->|"precedes"| thr36
    thr17 ==>|"implemented"| thr28
    thr36 -.->|"enabled"| thr18
    thr36 -.->|"enabled"| thr6
    thr37 -.->|"enabled"| thr36
    thr38 -->|"precedes"| thr6
    thr39 -->|"precedes"| thr6
    thr7 -->|"precedes"| thr39
    thr7 -->|"precedes"| thr38
    thr40 ==>|"implemented"| thr8
    thr8 -.->|"enabled"| thr10
    thr8 -.->|"enabled"| thr3
    thr9 -.->|"enabled"| thr14
    thr9 -.->|"enabled"| thr10
    thr9 -.->|"enabled"| thr3
    thr9 -.->|"enabled"| thr6
    thr14 -.->|"enabled"| thr9
    thr14 -.->|"enabled"| thr10
    thr14 -.->|"enabled"| thr3
    thr14 -.->|"enabled"| thr6
    thr11 -.->|"enabled"| thr3
    thr11 -.->|"enabled"| thr18
    thr11 -.->|"enabled"| thr41
    thr11 -.->|"enabled"| thr42
    thr43 -->|"precedes"| thr41
    thr44 -->|"precedes"| thr41
    thr45 -->|"precedes"| thr41
    thr39 ==>|"implemented"| thr43
    thr44 -->|"precedes"| thr38
    thr44 -->|"precedes"| thr39
    thr44 -->|"precedes"| thr46
    thr17 ==>|"implemented"| thr46
    thr41 -->|"precedes"| thr42
    thr10 -->|"precedes"| thr42
    thr42 -->|"precedes"| thr26
    thr42 -->|"precedes"| thr40
    thr12 ==>|"implemented"| thr3
    thr12 ==>|"implemented"| thr14
    thr12 ==>|"implemented"| thr8
    thr12 -.->|"enabled"| thr10
    thr12 <-.->|"synergize"| thr40
    thr1 -.->|"enabled"| thr14
    thr1 -.->|"enabled"| thr10
    thr1 -.->|"enabled"| thr3
    thr1 -.->|"enabled"| thr6
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41,thr42,thr43,thr44,thr45,thr46 threat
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
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/](https://www.microsoft.com/en-us/security/blog/2021/04/08/threat-matrix-for-storage/) |
| Public | 2 | [https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage) |
| Public | 3 | [https://www.microsoft.com/en-us/security/blog/2023/09/07/cloud-storage-security-whats-new-in-the-threat-matrix/](https://www.microsoft.com/en-us/security/blog/2023/09/07/cloud-storage-security-whats-new-in-the-threat-matrix/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2d7ed070-e5c5-4796-b150-ea1d02ed1785` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2025-05-27` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
