[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Gather Resource Data

*Threat vector · `threat::1.0` · version 2 · modified 2025-09-04 · TLP:CLEAR*

The “Gather Resource Data” technique is a key part of the reconnaissance phase in 
attacks against Azure environments. This activity focuses on enumerating information 
about resources within a target Azure tenant or subscription to support subsequent 
attack phases.

#### Example Attack Scenario

A threat actor gains access to a compromised identity in an Azure environment, such 
as via phishing or a leaked credential. Using this access, the attacker enumerates 
accessible resources (e.g., virtual machines, storage accounts, databases, and identity 
configurations) by executing read operations like `{resource}/*/read`. For example, 
if the account has Reader or even limited permissions, the attacker can list resource 
groups, virtual machines, Key Vaults, storage accounts, and see details such as 
configurations, names, and metadata. They might also list the names of secrets or 
certificates in a Key Vault—while unable to access the contents without elevated 
permissions, this reconnaissance helps prioritize attack targets.

#### Attack Goals and Impact

- **Goals:**
  - Develop a comprehensive map of the organization’s Azure environment.
  - Identify high-value resources (e.g., storage accounts with sensitive data, Key 
  Vaults, privileged identities).
  - Find weakly configured, over-permitted, or exposed resources (public endpoints, 
  misconfigured access policies).
  - Inform next stages of the attack (privilege escalation, lateral movement, data theft).

- **Potential Impact:**
  - **Accelerated compromise:** With detailed resource and configuration information, 
  attackers can quickly focus on the most lucrative or vulnerable targets.
  - **Increased stealth:** Attackers can tailor subsequent steps to avoid detection—targeting 
  overlooked or poorly monitored resources.
  - **Data exposure:** Identification of exposed storage or secrets can result in 
  immediate or subsequent sensitive data breaches.

#### Attack Flow and Methodology

1. **Automated Enumeration:** Utilizing Azure CLI, PowerShell (e.g., `Get-AzResource`, `az resource list`), 
REST APIs, or scripts, the attacker lists:
  - Resource groups and their contents
  - Virtual machines, storage accounts, databases, and Key Vaults
  - Permissions and access policies associated with resources
2. **Asset Profiling:** The attacker collects details on configurations, public IPs, 
RBAC permissions, and metadata for each resource.
3. **Vulnerability Identification:** Analysis focuses on resources where permissions, 
network exposure, or configurations suggest potential for privilege escalation or data access.
4. **Preparation for Next Stages:** The attacker plans lateral movement, privilege 
escalation, or direct attacks on data, using the knowledge obtained to target weak points.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, Windows, Linux, AWS::Storage, Azure::Security::Key Vault, Azure::Compute::Virtual Machines, Entra ID, Orchestration::Kubernetes, Web Servers, Switches, Serverless, Application Layer::HTTP, Database Management::PostgreSQL, Database Management::MongoDB, Security::SAML |
| Actors | Volt Typhoon, HAFNIUM, FIN13, [Enterprise] Salt Typhoon |
| ATT&CK | [`T1526`](https://attack.mitre.org/techniques/T1526) Cloud Service Discovery<br>[`T1087`](https://attack.mitre.org/techniques/T1087) Account Discovery<br>[`T1552.001`](https://attack.mitre.org/techniques/T1552/001) Unsecured Credentials: Credentials In Files<br>[`T1530`](https://attack.mitre.org/techniques/T1530) Data from Cloud Storage |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The attacker obtains credentials (via phishing, password spray, leaked keys) granting 
at least Reader access to the target Azure tenant.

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
        kc6(["Persistence<br>Azure - Key Vault<br>persistence +4"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure - Elevated Access<br>Toggle +6"])
        kc12(["Execution<br>Azure - Managed Device<br>Scripting +5"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+10"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Storage blobs data<br>collection +2"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - Backup Delete +4"])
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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Business disruption<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption<br>Increased operating costs |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Elevation of privilege<br>Modify configuration<br>Modify privileges<br>Modify data | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Modify privileges or permissions<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| AWS::Storage | AWS storage services |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Web Servers | HTTP servers and reverse proxies |
| Switches | Network switches |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Database Management::PostgreSQL | PostgreSQL open-source relational database |
| Database Management::MongoDB | MongoDB NoSQL document database |
| Security::SAML | Security Assertion Markup Language protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Volt Typhoon | `misp::f02679fa-5e85-4050-8eb5-c2677d93306f` | misp | [Microsoft] Volt Typhoon, a state-sponsored actor based in China that typically focuses on espionage and information gathering. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |
| FIN13 | `misp::60fa684d-c738-4b77-98fb-3f6605e2bb82` | misp | Since 2017, Mandiant has been tracking FIN13, an industrious and versatile financially motivated threat actor conducting long-term intrusions in Mexico with an activity timeframe stretching back as early as 2016. |
| [[Enterprise] Salt Typhoon](https://attack.mitre.org/groups/G1045) | `att&ck::G1045` | att&ck | [Salt Typhoon](https://attack.mitre.org/groups/G1045) is a People's Republic of China (PRC) state-backed actor that has been active since at least 2019 and responsible for numerous compromises of network infrastructure at major U.S.… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1552.001`](https://attack.mitre.org/techniques/T1552/001) | Unsecured Credentials: Credentials In Files | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. |
| [`T1087`](https://attack.mitre.org/techniques/T1087) | Account Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of valid accounts, usernames, or email addresses on a system or within a compromised environment. |
| [`T1526`](https://attack.mitre.org/techniques/T1526) | Cloud Service Discovery | Discovery | *No rule* | An adversary may attempt to enumerate the cloud services running on a system after gaining access. |
| [`T1530`](https://attack.mitre.org/techniques/T1530) | Data from Cloud Storage | Collection | *No rule* | Adversaries may access data from cloud storage. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Gather Resource Data
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Gather Resource<br>Data"}}
        thr3{{"Azure - Gather Role<br>Information"}}
        thr4{{"Azure - Gather User<br>Information"}}
        thr12{{"Azure - Key Vault<br>reconnaissance"}}
        thr15{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr22{{"Azure - Gather Application<br>Information"}}
        thr24{{"Azure - Port Mapping"}}
        thr25{{"Azure - Gather Victim Data"}}
        thr29{{"Azure - Public Accessible<br>Resource"}}
        thr31{{"Azure - Storage container<br>reconnaissance"}}
        thr34{{"Azure - Storage Blobs<br>Reconnaissance"}}
    end
    subgraph lane2["Delivery"]
        thr40{{"Malicious container image<br>deployed"}}
        thr54{{"Spearphishing Link"}}
        thr55{{"Spearphishing Attachment"}}
        thr56{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr58{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr57{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr13{{"Azure - Key Vault<br>persistence"}}
        thr20{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr21{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr43{{"Azure - App registration<br>persistence"}}
        thr50{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane5["Command & Control"]
        thr47{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr5{{"Azure - Elevated Access<br>Toggle"}}
        thr10{{"Azure - Local Resource<br>Hijack"}}
        thr26{{"Azure - Privileged<br>Identity Management Role"}}
        thr27{{"Cloud IAM role assumption"}}
        thr36{{"Azure - Principal<br>Impersonation"}}
        thr42{{"Azure AD Connect abuse"}}
        thr52{{"Azure app registration -<br>privilege escalation"}}
    end
    subgraph lane7["Execution"]
        thr18{{"Azure - Managed Device<br>Scripting"}}
        thr19{{"Code execution via custom<br>script extensions in Azure"}}
        thr28{{"Scheduled task creation<br>using Azure CloudShell"}}
        thr32{{"Azure - Virtual Machine<br>Scripting"}}
        thr39{{"Azure - Unmanaged<br>Scripting"}}
        thr44{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr11{{"Consent phishing attack"}}
        thr14{{"Azure - KeyVault Dumping"}}
        thr16{{"Secrets stored in<br>repository"}}
        thr17{{"Resource Secret Reveal in<br>Azure"}}
        thr35{{"Azure - Steal Service<br>Principal Certificate"}}
        thr41{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr45{{"Ghost logins attempts"}}
        thr51{{"MFA Bypass Techniques"}}
        thr59{{"SIM-card swapping"}}
        thr60{{"Pass-the-cookie Attack"}}
    end
    subgraph lane9["Lateral Movement"]
        thr37{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr53{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr61{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane10["Collection"]
        thr38{{"Azure - Storage blobs data<br>collection"}}
        thr46{{"Azure - Hijack Entra ID<br>Applications"}}
        thr49{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr2{{"Azure - Backup Delete"}}
        thr6{{"Azure - File Share<br>Mounting"}}
        thr9{{"Azure - Storage Account<br>Replication"}}
        thr30{{"Azure - SAS URI Generation"}}
        thr33{{"Azure - Soft-Delete<br>Recovery"}}
    end
    thr7{{"Azure - Storage account<br>reconnaissance"}}
    thr23{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr48{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr6 -.->|"enabled"| thr1
    thr6 -.->|"enabled"| thr7
    thr6 -.->|"enabled"| thr8
    thr6 <-.->|"synergize"| thr9
    thr6 <-.->|"synergize"| thr10
    thr6 -->|"precedes"| thr11
    thr12 -.->|"enabled"| thr1
    thr12 -.->|"enabled"| thr8
    thr13 ==>|"implemented"| thr12
    thr14 -.->|"enabled"| thr1
    thr14 -.->|"enabled"| thr12
    thr14 -.->|"enabled"| thr8
    thr14 -.->|"enabled"| thr15
    thr14 <-.->|"synergize"| thr13
    thr14 <-.->|"synergize"| thr16
    thr14 <-.->|"synergize"| thr17
    thr10 -->|"precedes"| thr1
    thr1 -->|"precedes"| thr18
    thr3 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr18
    thr18 -->|"precedes"| thr19
    thr18 -->|"precedes"| thr20
    thr21 -.->|"enabled"| thr1
    thr21 -.->|"enabled"| thr22
    thr21 -.->|"enabled"| thr15
    thr21 -->|"precedes"| thr8
    thr21 -->|"precedes"| thr19
    thr21 -->|"precedes"| thr20
    thr21 -->|"precedes"| thr23
    thr24 -.->|"enabled"| thr1
    thr24 -.->|"enabled"| thr25
    thr24 -.->|"enabled"| thr15
    thr1 -->|"precedes"| thr26
    thr3 -->|"precedes"| thr26
    thr26 -->|"precedes"| thr27
    thr26 -->|"precedes"| thr28
    thr29 <-.->|"synergize"| thr1
    thr30 ==>|"implemented"| thr1
    thr30 ==>|"implemented"| thr31
    thr30 -.->|"enabled"| thr32
    thr33 -.->|"enabled"| thr1
    thr33 -.->|"enabled"| thr15
    thr33 -.->|"enabled"| thr25
    thr33 -.->|"enabled"| thr12
    thr33 -.->|"enabled"| thr34
    thr33 -.->|"enabled"| thr31
    thr33 ==>|"implemented"| thr8
    thr33 <-.->|"synergize"| thr2
    thr17 -.->|"enabled"| thr33
    thr1 -->|"precedes"| thr35
    thr3 -->|"precedes"| thr35
    thr8 -->|"precedes"| thr35
    thr35 -->|"precedes"| thr19
    thr35 -->|"precedes"| thr20
    thr35 -.->|"enabled"| thr36
    thr35 -.->|"enabled"| thr15
    thr35 -.->|"enabled"| thr37
    thr7 -.->|"enabled"| thr1
    thr7 -.->|"enabled"| thr34
    thr7 -.->|"enabled"| thr8
    thr7 -.->|"enabled"| thr15
    thr38 -.->|"enabled"| thr1
    thr38 -.->|"enabled"| thr8
    thr38 -.->|"enabled"| thr15
    thr34 -.->|"enabled"| thr1
    thr34 -.->|"enabled"| thr7
    thr34 -.->|"enabled"| thr8
    thr34 -.->|"enabled"| thr15
    thr31 -.->|"enabled"| thr1
    thr31 -.->|"enabled"| thr7
    thr31 -.->|"enabled"| thr8
    thr31 -.->|"enabled"| thr15
    thr1 -->|"precedes"| thr39
    thr3 -->|"precedes"| thr39
    thr8 -->|"precedes"| thr39
    thr39 -->|"precedes"| thr19
    thr39 -->|"precedes"| thr20
    thr39 -->|"precedes"| thr23
    thr1 -->|"precedes"| thr32
    thr3 -->|"precedes"| thr32
    thr8 -->|"precedes"| thr32
    thr32 -->|"precedes"| thr19
    thr32 -->|"precedes"| thr20
    thr32 -->|"precedes"| thr23
    thr32 -->|"precedes"| thr40
    thr17 ==>|"implemented"| thr1
    thr17 ==>|"implemented"| thr7
    thr17 ==>|"implemented"| thr12
    thr17 -.->|"enabled"| thr8
    thr17 <-.->|"synergize"| thr13
    thr3 -->|"precedes"| thr37
    thr3 -->|"precedes"| thr19
    thr3 -->|"precedes"| thr27
    thr19 -.->|"enabled"| thr3
    thr19 -.->|"enabled"| thr8
    thr8 -->|"precedes"| thr37
    thr8 -->|"precedes"| thr41
    thr8 -->|"precedes"| thr42
    thr8 -->|"precedes"| thr43
    thr8 -->|"precedes"| thr44
    thr8 -->|"precedes"| thr45
    thr8 -->|"precedes"| thr46
    thr8 -->|"precedes"| thr47
    thr8 -->|"precedes"| thr48
    thr8 -->|"precedes"| thr49
    thr8 -->|"precedes"| thr50
    thr8 -->|"precedes"| thr20
    thr51 ==>|"implemented"| thr41
    thr42 -.->|"enabled"| thr8
    thr52 -->|"precedes"| thr43
    thr52 -.->|"enabled"| thr36
    thr52 -.->|"enabled"| thr8
    thr52 -.->|"enabled"| thr22
    thr36 -->|"precedes"| thr8
    thr36 -->|"precedes"| thr22
    thr51 ==>|"implemented"| thr45
    thr22 -.->|"enabled"| thr3
    thr22 -.->|"enabled"| thr15
    thr53 -.->|"enabled"| thr22
    thr54 -->|"precedes"| thr15
    thr55 -->|"precedes"| thr15
    thr56 -->|"precedes"| thr4
    thr57 -->|"precedes"| thr4
    thr58 -->|"precedes"| thr4
    thr55 ==>|"implemented"| thr56
    thr57 -->|"precedes"| thr54
    thr57 -->|"precedes"| thr55
    thr57 -->|"precedes"| thr59
    thr51 ==>|"implemented"| thr59
    thr4 -->|"precedes"| thr5
    thr8 -->|"precedes"| thr5
    thr5 -->|"precedes"| thr43
    thr5 -->|"precedes"| thr13
    thr9 -.->|"enabled"| thr7
    thr9 -.->|"enabled"| thr34
    thr9 -.->|"enabled"| thr31
    thr9 -->|"precedes"| thr8
    thr54 -->|"precedes"| thr11
    thr60 ==>|"implemented"| thr11
    thr41 -->|"precedes"| thr60
    thr51 ==>|"implemented"| thr60
    thr25 -->|"precedes"| thr55
    thr25 -->|"precedes"| thr54
    thr41 -->|"precedes"| thr1
    thr61 -->|"precedes"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41,thr42,thr43,thr44,thr45,thr46,thr47,thr48,thr49,thr50,thr51,thr52,thr53,thr54,thr55,thr56,thr57,thr58,thr59,thr60,thr61 threat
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
| `succeeds` | [Adversary in the Middle phishing sites to bypass MFA](adversary-in-the-middle-phishing-sites-to-bypass-mfa.md) | sequence | An adversary may obtain information and data within a resource. |
| `succeeds` | [Azure - Modify federation trust to accept externally signed tokens](azure-modify-federation-trust-to-accept-externally-signed-tokens.md) | sequence | An adversary may obtain information and data within a resource. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT107/AZT107/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT107/AZT107/) |
| Public | 2 | [https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/cloud-forensics-why-enabling-microsoft-azure-key-vault-logs-matters/4432149](https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/cloud-forensics-why-enabling-microsoft-azure-key-vault-logs-matters/4432149) |
| Public | 3 | [https://www.bdosecurity.de/en-gb/insights/security-column/cloud-hacking-the-azure-cyber-kill-chain-part-1](https://www.bdosecurity.de/en-gb/insights/security-column/cloud-hacking-the-azure-cyber-kill-chain-part-1) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b1593e0b-1b3b-462d-9ab6-21d1c136469d` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-08-07` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
