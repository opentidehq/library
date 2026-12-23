[Catalogue](../README.md) / [Threat vectors](README.md)

# Collecting sensitive information via custom script extensions

*Threat vector · `threat::1.0` · version 1 · modified 2025-06-11 · TLP:CLEAR*

Custom Script Extensions in Azure are powerful automation tools for configuring 
and managing Virtual Machines (VMs). However, attackers can exploit these extensions 
to collect sensitive information in a variety of ways.

## Credential Harvesting
- **Stored Credentials:** Attackers deploy scripts that search for credentials stored 
in plaintext files, configuration files, or environment variables.
- **Credential Managers:** Scripts can target credential managers or vaults such 
as Azure Key Vault, Windows Credential Manager, or third-party vaults to extract 
stored credentials.

## Configuration Files and Secrets
- **Configuration Files:** Scripts can systematically search for and exfiltrate 
configuration files containing sensitive data like database connection strings, 
API keys, or other secrets.
- **Environment Variables:** Attackers can extract environment variables that hold 
sensitive configuration or authentication information.

## Log Files and Audit Trails
- **Log Files:** Scripts can access and exfiltrate log files that may contain sensitive 
information, such as authentication logs, database logs, or application logs.
- **Audit Trails:** Attackers can collect and exfiltrate audit trails that record 
administrative actions or other sensitive activities.

## Memory Scraping
- **Running Processes:** Scripts can be designed to scrape memory from running processes 
to extract sensitive information like session tokens, encryption keys, or other 
in-memory data.
- **DLL Injection:** Attackers can use DLL injection techniques within scripts to 
extract sensitive data from running processes.

## Network Traffic Interception
- **Network Sniffing:** Scripts can enable network sniffing tools to capture sensitive 
information transmitted over the network.
- **Proxy Servers:** Attackers can configure proxy servers via scripts to intercept 
and log network traffic, capturing sensitive data in transit.

## Exploitation of Vulnerabilities
- **Unpatched Software:** Attackers can exploit vulnerabilities in unpatched software 
to gain elevated privileges and execute scripts that collect sensitive information.
- **Misconfigurations:** Misconfigurations in the VM or the environment can be exploited 
to deploy and run malicious scripts.

## Data Exfiltration Channels
- **External Storage:** Scripts can exfiltrate collected data to external storage 
solutions such as Azure Blob Storage, external servers, or other cloud storage services.
- **Email Exfiltration:** Attackers can use scripts to send sensitive information 
via email to an external address.
- **Command and Control (C2) Servers:** Scripts can communicate with C2 servers 
to exfiltrate data and receive further instructions.

## Persistent Data Collection
- **Scheduled Tasks:** Attackers can create scheduled tasks or services that periodically 
execute scripts to collect and exfiltrate sensitive information over time.
- **Backdoor Scripts:** Scripts can be designed to act as backdoors, allowing attackers 
to execute commands and collect data as needed.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Azure, Windows, Linux, Azure::Security::Entra ID, Azure::Storage::Blob Storage, AWS::Storage, Azure::Security::Key Vault, Azure::Compute::Virtual Machines, Serverless, Application Layer::HTTP, Database Management::PostgreSQL, Database Management::MongoDB, Container Runtime::Docker |
| ATT&CK | [`T1059`](https://attack.mitre.org/techniques/T1059) Command and Scripting Interpreter<br>[`T1651`](https://attack.mitre.org/techniques/T1651) Cloud Administration Command<br>[`T1119`](https://attack.mitre.org/techniques/T1119) Automated Collection |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attackers need to gain access to an Azure account with the Virtual Machine Contributor 
role (or equivalent) can use custom script extensions to execute arbitrary code 
as SYSTEM or root on VMs.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Tampering<br>Repudiation<br>Infrastructure Compromise | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Azure::Storage::Blob Storage | Azure Blob Storage (object storage) |
| AWS::Storage | AWS storage services |
| Azure::Security::Key Vault | Azure Key Vault secrets and key management |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Database Management::PostgreSQL | PostgreSQL open-source relational database |
| Database Management::MongoDB | MongoDB NoSQL document database |
| Container Runtime::Docker | Docker Engine container runtime |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059`](https://attack.mitre.org/techniques/T1059) | Command and Scripting Interpreter | Execution | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. |
| [`T1651`](https://attack.mitre.org/techniques/T1651) | Cloud Administration Command | Execution | *No rule* | Adversaries may abuse cloud management services to execute commands within virtual machines. |
| [`T1119`](https://attack.mitre.org/techniques/T1119) | Automated Collection | Collection | *No rule* | Once established within a system or network, an adversary may use automated techniques for collecting internal data. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Collecting sensitive information via custom script extensions
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr6{{"Azure - Gather Application<br>Information"}}
        thr7{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr10{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr12{{"Malicious container image<br>deployed"}}
        thr29{{"Spearphishing Link"}}
        thr30{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr2{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr5{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr16{{"Azure - App registration<br>persistence"}}
        thr23{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr20{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr15{{"Azure AD Connect abuse"}}
        thr25{{"Azure app registration -<br>privilege escalation"}}
        thr26{{"Azure - Principal<br>Impersonation"}}
        thr28{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr4{{"Code execution via custom<br>script extensions in Azure"}}
        thr9{{"Azure - Unmanaged<br>Scripting"}}
        thr11{{"Azure - Virtual Machine<br>Scripting"}}
        thr17{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr3{{"Azure - Valid Credentials"}}
        thr14{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr18{{"Ghost logins attempts"}}
        thr24{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr13{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr31{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr19{{"Azure - Hijack Entra ID<br>Applications"}}
        thr22{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr1{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr21{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr2 -->|"precedes"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -.->|"enabled"| thr7
    thr2 -.->|"enabled"| thr8
    thr9 -->|"precedes"| thr1
    thr9 -->|"precedes"| thr4
    thr9 -->|"precedes"| thr5
    thr10 -->|"precedes"| thr9
    thr7 -->|"precedes"| thr9
    thr3 -->|"precedes"| thr9
    thr11 -->|"precedes"| thr1
    thr11 -->|"precedes"| thr4
    thr11 -->|"precedes"| thr5
    thr11 -->|"precedes"| thr12
    thr10 -->|"precedes"| thr11
    thr7 -->|"precedes"| thr11
    thr3 -->|"precedes"| thr11
    thr3 -->|"precedes"| thr13
    thr3 -->|"precedes"| thr14
    thr3 -->|"precedes"| thr15
    thr3 -->|"precedes"| thr16
    thr3 -->|"precedes"| thr17
    thr3 -->|"precedes"| thr18
    thr3 -->|"precedes"| thr19
    thr3 -->|"precedes"| thr20
    thr3 -->|"precedes"| thr21
    thr3 -->|"precedes"| thr22
    thr3 -->|"precedes"| thr23
    thr3 -->|"precedes"| thr5
    thr24 ==>|"implemented"| thr14
    thr15 -.->|"enabled"| thr3
    thr25 -->|"precedes"| thr16
    thr25 -.->|"enabled"| thr26
    thr25 -.->|"enabled"| thr3
    thr25 -.->|"enabled"| thr6
    thr26 -->|"precedes"| thr3
    thr26 -->|"precedes"| thr6
    thr24 ==>|"implemented"| thr18
    thr6 -.->|"enabled"| thr10
    thr6 -.->|"enabled"| thr8
    thr27 -.->|"enabled"| thr6
    thr10 -->|"precedes"| thr13
    thr10 -->|"precedes"| thr4
    thr10 -->|"precedes"| thr28
    thr4 -.->|"enabled"| thr10
    thr4 -.->|"enabled"| thr3
    thr29 -->|"precedes"| thr8
    thr30 -->|"precedes"| thr8
    thr14 -->|"precedes"| thr7
    thr31 -->|"precedes"| thr7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31 threat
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

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-windows](https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-windows) |
| Public | 2 | [https://www.netspi.com/blog/technical-blog/cloud-pentesting/attacking-azure-with-custom-script-extensions/](https://www.netspi.com/blog/technical-blog/cloud-pentesting/attacking-azure-with-custom-script-extensions/) |
| Public | 3 | [https://blog.devsecopsguides.com/p/attacking-azure](https://blog.devsecopsguides.com/p/attacking-azure) |
| Public | 4 | [https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-linux](https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-linux) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b954303c-0ad0-4dc0-b5ca-492c3de9cd53` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-06-11` |
| Modified | `2025-06-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
