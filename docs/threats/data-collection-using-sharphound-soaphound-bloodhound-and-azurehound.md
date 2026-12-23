[Catalogue](../README.md) / [Threat vectors](README.md)

# Data collection using SharpHound, SoapHound, Bloodhound and Azurehound

*Threat vector · `threat::1.0` · version 2 · modified 2025-05-12 · TLP:CLEAR*

The threat vector of data collection using SharpHound, BloodHound, and AzureHound 
represents a sophisticated method for gathering and analyzing information about 
an organization's Active Directory (AD) and Azure environments. This vector is 
particularly concerning because it can be used by both security professionals and 
malicious actors to map out potential attack paths and vulnerabilities.    

## Tools Overview    

**SharpHound**: A data collection tool designed for Active Directory environments. 
It gathers information about users, groups, computers, and their relationships within 
the AD structure.    

**BloodHound**: A visualization tool that ingests data collected by SharpHound and 
AzureHound. It presents the information in a graph format, allowing for the identification 
of complex attack paths and security misconfigurations.    

**AzureHound**: The cloud counterpart to SharpHound, specifically designed to collect 
data from Azure Active Directory and Azure Resource Manager.    

**SoapHound**: It is an enumeration tool in Active Directory Web Services (ADWS) debug logs. 
ADWS enumeration creates multiple GetXmlValue events for each attribute, it leverages the ADWS 
protocol (SOAP over port 9389) instead of traditional LDAP queries.
LDAP queries are wrapped within a series of SOAP messages, which are sent to the ADWS server 
using NET TCP Binding communication channel. Following, ADWS server unwraps the LDAP queries
and forwards them to the LDAP server running on the same Domain Controller. As a result, LDAP
traffic is not sent via the wire and therefore is not easily detected by common monitoring tools.


## Threat Vector Mechanics    

The mechanics of this threat vector involve the systematic collection, processing, 
and analysis of data from Active Directory (AD) and Azure environments to identify 
potential attack paths. Here's how it works:    

1. **Data Collection**:
  - **SharpHound** gathers data from Active Directory using LDAP/LDAPS queries 
  and RPC over named pipes. It collects information on domain trusts, object properties 
  (users, groups, computers, etc.), ACLs, group memberships, and more.
  - **AzureHound** collects data from Azure AD and Azure Resource Manager (AzureRM) 
  using Microsoft Graph and Azure REST APIs. It retrieves information about admin 
  roles, users, groups, apps, devices, service principals, and other Azure objects 
  accessible to the authenticated user.
  - These tools generate JSON files containing detailed information about the target 
  environment.    

2. **Data Packaging**:
  - The collected data is compressed into ZIP files for efficient transfer and 
  storage. These files are ready for ingestion into the BloodHound database.    

3. **Data Ingestion**:
  - The ZIP files are imported into a Neo4j graph database via the BloodHound interface. 
  This database serves as the backbone for analyzing relationships and permissions 
  within the collected data.    

4. **Graph Analysis**:
  - BloodHound visualizes the data as a graph where nodes represent objects 
  (e.g., users, groups, computers) and edges represent relationships or permissions 
  (e.g., group memberships or access rights).
  - Users can perform Cypher queries to identify attack paths such as privilege 
  escalation opportunities or lateral movement routes.    

5. **Attack Path Discovery**:
  - The visualized graph highlights misconfigurations or exploitable relationships 
  that attackers can leverage (e.g., accounts with excessive privileges or vulnerable trust relationships).    

This process enables attackers to systematically uncover weaknesses in AD or Azure 
environments for exploitation.

### How the Threat Works

- **Stealthy Protocol**: SOAPHound uses ADWS, which is less commonly monitored than 
LDAP, allowing attackers to collect data with minimal detection.
- **Bulk Collection**: It gathers large amounts of directory data-such as users, 
groups, computers, group memberships, and access control lists (ACLs)-in a few bulk 
queries rather than thousands of individual LDAP requests.
- **Sensitive Information**: The data collected includes everything needed to map 
attack paths, identify privilege escalation opportunities, and plan lateral movement 
within the AD environment.
- **BloodHound Compatibility**: The output is formatted for BloodHound, a tool used 
to visualize and analyze attack paths in AD.

### Key Data Collected

- **User and Group Listings**: Names, SIDs, group memberships.
- **Computer Accounts**: Details about machines in the domain.
- **ACLs/Permissions**: Who has rights over what objects.
- **Certificate Authority Info**: For potential abuse in AD CS attacks.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Embedded, Azure, Azure::Security::Entra ID, Windows, Active Directory, Azure::Compute::Kubernetes Service, Linux, Entra ID, Web Servers, Azure::Compute::Virtual Machines, Serverless, Email, Application Layer::HTTP, Container Runtime::Docker, AWS::Compute::EC2, Security::SAML, Kerberos |
| Actors | WIZARD SPIDER, APT29, TA505 |
| ATT&CK | [`T1087`](https://attack.mitre.org/techniques/T1087) Account Discovery<br>[`T1069`](https://attack.mitre.org/techniques/T1069) Permission Groups Discovery<br>[`T1482`](https://attack.mitre.org/techniques/T1482) Domain Trust Discovery<br>[`T1018`](https://attack.mitre.org/techniques/T1018) Remote System Discovery<br>[`T1201`](https://attack.mitre.org/techniques/T1201) Password Policy Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attackers need to establish an initial presence within the target environment, in 
order to gather sufficient permissions to execute the data collection tools.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing with an<br>attachment extension .rdp<br>+3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - External Entity<br>Access +5"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Elevated Access<br>Toggle +4"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+9"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Storage blobs data<br>collection +2"])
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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Lose Capabilities<br>Catastrophic Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>The organization will lose a major part of its capacity to fulfill its strategic objective, and may not be able to recover fully or at all. |
| Leverage | Spoofing<br>Tampering<br>Repudiation<br>Infrastructure Compromise<br>Information Disclosure<br>Elevation of privilege | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Embedded | Embedded and real-time operating systems |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Azure::Compute::Kubernetes Service | Azure Kubernetes Service (AKS) |
| Linux | Linux-based operating systems (all distributions) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Web Servers | HTTP servers and reverse proxies |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Email | Email infrastructure and services |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Container Runtime::Docker | Docker Engine container runtime |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| Security::SAML | Security Assertion Markup Language protocol |
| Kerberos | Kerberos network authentication protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| WIZARD SPIDER | `misp::bdf4fe4f-af8a-495f-a719-cf175cecda1f` | misp | Wizard Spider is reportedly associated with Grim Spider and Lunar Spider. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| TA505 | `misp::03c80674-35f8-4fe0-be2b-226ed0fcd69f` | misp | TA505, the name given by Proofpoint, has been in the cybercrime business for at least four years. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1018`](https://attack.mitre.org/techniques/T1018) | Remote System Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of other systems by IP address, hostname, or other logical identifier on a network that may be used for Lateral Movement from the current system. |
| [`T1069`](https://attack.mitre.org/techniques/T1069) | Permission Groups Discovery | Discovery | *No rule* | Adversaries may attempt to discover group and permission settings. |
| [`T1087`](https://attack.mitre.org/techniques/T1087) | Account Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of valid accounts, usernames, or email addresses on a system or within a compromised environment. |
| [`T1201`](https://attack.mitre.org/techniques/T1201) | Password Policy Discovery | Discovery | *No rule* | Adversaries may attempt to access detailed information about the password policy used within an enterprise network or cloud environment. |
| [`T1482`](https://attack.mitre.org/techniques/T1482) | Domain Trust Discovery | Discovery | *No rule* | Adversaries may attempt to gather information on domain trust relationships that may be used to identify lateral movement opportunities in Windows multi-domain/forest environments. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Data collection using SharpHound, SoapHound, Bloodhound and Azurehound
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr4{{"Azure - Gather Victim Data"}}
        thr5{{"Azure - Gather User<br>Information"}}
        thr9{{"Azure - Gather Application<br>Information"}}
        thr10{{"Azure - Gather Role<br>Information"}}
        thr14{{"Azure - Key Vault<br>reconnaissance"}}
        thr15{{"Azure - Gather Resource<br>Data"}}
        thr23{{"Azure - Port Mapping"}}
        thr28{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr29{{"Azure - Storage container<br>reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr35{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr37{{"Social engineering attack<br>using Microsoft Teams"}}
        thr38{{"Spearphishing Attachment"}}
        thr39{{"Spearphishing Link"}}
    end
    subgraph lane3["Social Engineering"]
        thr36{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr2{{"Azure - External Entity<br>Access"}}
        thr16{{"Azure - Key Vault<br>persistence"}}
        thr19{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr21{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr26{{"Azure - App registration<br>persistence"}}
        thr49{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane5["Command & Control"]
        thr7{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr3{{"Azure - Elevated Access<br>Toggle"}}
        thr12{{"Azure app registration -<br>privilege escalation"}}
        thr25{{"Azure - Principal<br>Impersonation"}}
        thr43{{"Azure AD Connect abuse"}}
        thr50{{"Cloud IAM role assumption"}}
    end
    subgraph lane7["Execution"]
        thr20{{"Code execution via custom<br>script extensions in Azure"}}
        thr44{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr6{{"Azure - Valid Credentials"}}
        thr13{{"Azure - KeyVault Dumping"}}
        thr17{{"Secrets stored in<br>repository"}}
        thr18{{"Resource Secret Reveal in<br>Azure"}}
        thr24{{"Azure - Service Principal<br>Secret Reveal"}}
        thr31{{"Azure - Steal Service<br>Principal Certificate"}}
        thr40{{"SIM-card swapping"}}
        thr41{{"MFA Bypass Techniques"}}
        thr42{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr45{{"Ghost logins attempts"}}
    end
    subgraph lane9["Lateral Movement"]
        thr8{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr11{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr32{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
    end
    subgraph lane10["Collection"]
        thr34{{"Azure - Storage blobs data<br>collection"}}
        thr46{{"Azure - Hijack Entra ID<br>Applications"}}
        thr48{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr27{{"Azure - Soft-Delete<br>Recovery"}}
        thr30{{"Azure - Backup Delete"}}
    end
    thr22{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr33{{"Azure - Storage account<br>reconnaissance"}}
    thr47{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 ==>|"implemented"| thr6
    thr2 ==>|"implemented"| thr4
    thr2 <-.->|"synergize"| thr7
    thr2 <-.->|"synergize"| thr8
    thr9 -.->|"enabled"| thr1
    thr9 -.->|"enabled"| thr10
    thr11 -.->|"enabled"| thr9
    thr12 -.->|"enabled"| thr9
    thr13 -.->|"enabled"| thr1
    thr13 -.->|"enabled"| thr14
    thr13 -.->|"enabled"| thr15
    thr13 -.->|"enabled"| thr6
    thr13 <-.->|"synergize"| thr16
    thr13 <-.->|"synergize"| thr17
    thr13 <-.->|"synergize"| thr18
    thr19 -.->|"enabled"| thr1
    thr19 -.->|"enabled"| thr9
    thr19 -.->|"enabled"| thr15
    thr19 -->|"precedes"| thr6
    thr19 -->|"precedes"| thr20
    thr19 -->|"precedes"| thr21
    thr19 -->|"precedes"| thr22
    thr23 -.->|"enabled"| thr1
    thr23 -.->|"enabled"| thr4
    thr23 -.->|"enabled"| thr15
    thr24 -.->|"enabled"| thr1
    thr24 -.->|"enabled"| thr4
    thr24 -.->|"enabled"| thr9
    thr24 -.->|"enabled"| thr25
    thr26 -.->|"enabled"| thr24
    thr12 -.->|"enabled"| thr24
    thr24 ==>|"implemented"| thr6
    thr27 -.->|"enabled"| thr1
    thr27 -.->|"enabled"| thr15
    thr27 -.->|"enabled"| thr4
    thr27 -.->|"enabled"| thr14
    thr27 -.->|"enabled"| thr28
    thr27 -.->|"enabled"| thr29
    thr27 ==>|"implemented"| thr6
    thr27 <-.->|"synergize"| thr30
    thr18 -.->|"enabled"| thr27
    thr31 -.->|"enabled"| thr1
    thr31 -.->|"enabled"| thr25
    thr31 -.->|"enabled"| thr32
    thr10 -->|"precedes"| thr31
    thr15 -->|"precedes"| thr31
    thr6 -->|"precedes"| thr31
    thr31 -->|"precedes"| thr20
    thr31 -->|"precedes"| thr21
    thr33 -.->|"enabled"| thr1
    thr33 -.->|"enabled"| thr28
    thr33 -.->|"enabled"| thr6
    thr33 -.->|"enabled"| thr15
    thr34 -.->|"enabled"| thr1
    thr34 -.->|"enabled"| thr6
    thr34 -.->|"enabled"| thr15
    thr28 -.->|"enabled"| thr1
    thr28 -.->|"enabled"| thr33
    thr28 -.->|"enabled"| thr6
    thr28 -.->|"enabled"| thr15
    thr29 -.->|"enabled"| thr1
    thr29 -.->|"enabled"| thr33
    thr29 -.->|"enabled"| thr6
    thr29 -.->|"enabled"| thr15
    thr5 -->|"precedes"| thr3
    thr6 -->|"precedes"| thr3
    thr3 -->|"precedes"| thr26
    thr3 -->|"precedes"| thr16
    thr35 -->|"precedes"| thr5
    thr36 -->|"precedes"| thr5
    thr37 -->|"precedes"| thr5
    thr38 ==>|"implemented"| thr35
    thr36 -->|"precedes"| thr39
    thr36 -->|"precedes"| thr38
    thr36 -->|"precedes"| thr40
    thr41 ==>|"implemented"| thr40
    thr6 -->|"precedes"| thr32
    thr6 -->|"precedes"| thr42
    thr6 -->|"precedes"| thr43
    thr6 -->|"precedes"| thr26
    thr6 -->|"precedes"| thr44
    thr6 -->|"precedes"| thr45
    thr6 -->|"precedes"| thr46
    thr6 -->|"precedes"| thr7
    thr6 -->|"precedes"| thr47
    thr6 -->|"precedes"| thr48
    thr6 -->|"precedes"| thr49
    thr6 -->|"precedes"| thr21
    thr41 ==>|"implemented"| thr42
    thr43 -.->|"enabled"| thr6
    thr12 -->|"precedes"| thr26
    thr12 -.->|"enabled"| thr25
    thr12 -.->|"enabled"| thr6
    thr25 -->|"precedes"| thr6
    thr25 -->|"precedes"| thr9
    thr41 ==>|"implemented"| thr45
    thr10 -->|"precedes"| thr32
    thr10 -->|"precedes"| thr20
    thr10 -->|"precedes"| thr50
    thr20 -.->|"enabled"| thr10
    thr20 -.->|"enabled"| thr6
    thr4 -->|"precedes"| thr38
    thr4 -->|"precedes"| thr39
    thr16 ==>|"implemented"| thr14
    thr14 -.->|"enabled"| thr6
    thr14 -.->|"enabled"| thr15
    thr42 -->|"precedes"| thr15
    thr8 -->|"precedes"| thr15
    thr18 ==>|"implemented"| thr15
    thr18 ==>|"implemented"| thr33
    thr18 ==>|"implemented"| thr14
    thr18 -.->|"enabled"| thr6
    thr18 <-.->|"synergize"| thr16
    thr30 -.->|"enabled"| thr15
    thr30 -.->|"enabled"| thr10
    thr30 -.->|"enabled"| thr5
    thr30 -.->|"enabled"| thr3
    thr39 -->|"precedes"| thr1
    thr38 -->|"precedes"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41,thr42,thr43,thr44,thr45,thr46,thr47,thr48,thr49,thr50 threat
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
| `succeeds` | [Spearphishing Link](spearphishing-link.md) | sequence | Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. |
| `succeeds` | [Spearphishing Attachment](spearphishing-attachment.md) | sequence | In Spearphishing Attachment attacks, recipients receive emails that contain malicious attachments. The email message entices users to open the attachment(s) using the knowlege gained. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.evolvesecurity.com/blog-posts/tools-of-the-trade-tracking-security-misconfigurations-with-bloodhound](https://www.evolvesecurity.com/blog-posts/tools-of-the-trade-tracking-security-misconfigurations-with-bloodhound) |
| Public | 2 | [https://bloodhound.readthedocs.io/en/latest/data-analysis/bloodhound-gui.html](https://bloodhound.readthedocs.io/en/latest/data-analysis/bloodhound-gui.html) |
| Public | 3 | [https://www.sans.org/blog/bloodhound-sniffing-out-path-through-windows-domains/](https://www.sans.org/blog/bloodhound-sniffing-out-path-through-windows-domains/) |
| Public | 4 | [https://support.bloodhoundenterprise.io/hc/en-us/articles/9263138135963-SharpHound-Enterprise-Data-Collection-and-Permissions](https://support.bloodhoundenterprise.io/hc/en-us/articles/9263138135963-SharpHound-Enterprise-Data-Collection-and-Permissions) |
| Public | 5 | [https://posts.specterops.io/introducing-bloodhound-4-0-the-azure-update-9b2b26c5e350](https://posts.specterops.io/introducing-bloodhound-4-0-the-azure-update-9b2b26c5e350) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `53063205-4404-4e6d-a2f5-d566c6085d96` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-03-20` |
| Modified | `2025-05-12` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
