[Catalogue](../README.md) / [Threat vectors](README.md)

# Code execution via custom script extensions in Azure

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-08 · TLP:CLEAR*

The Azure Custom Script Extension (CSE) is designed to automate post-deployment 
tasks on virtual machines (VMs) by downloading and executing scripts provided by 
users. While this is intended for legitimate configuration and management, it introduces 
a powerful threat vector: attackers with sufficient Azure permissions can leverage 
CSE to execute arbitrary code as SYSTEM (Windows) or root (Linux) on any accessible VM.

### How Attackers Exploit This Vector

- **Privilege Abuse**: If an attacker compromises an account with the *Virtual Machine 
Contributor* role or any role that grants `Microsoft.Compute/virtualMachines/extensions/write` 
permissions, they can deploy or update custom script extensions on target VMs.
- **Arbitrary Code Execution**: The attacker can specify any script (PowerShell, Bash, etc.) 
to be downloaded from a remote location (such as a malicious website or public repository) 
and executed with the highest local privileges on the VM.
- **Bypassing Network Controls**: Because CSE operates through the Azure control 
plane, it does not require direct network access to the VM. Scripts can be executed 
even if RDP or SSH ports are closed, bypassing traditional network-based restrictions.
- **Persistence and Lateral Movement**: Attackers can use CSE to establish persistence 
(e.g., by installing backdoors), harvest credentials, or pivot to other resources 
within the environment.
- **Stealth**: Since CSE operations are part of normal Azure VM management workflows, 
malicious activity may blend in with legitimate administrative actions.

### Example Attack Scenario
- An attacker uploads a malicious script to a public storage location.
- Using compromised credentials with the necessary Azure permissions, the attacker 
configures the CSE on a target VM to download and execute the script.
- The script runs as SYSTEM/root, granting full control over the VM, and can perform 
actions such as installing malware, mining cryptocurrency, exfiltrating data, or 
creating new privileged accounts.

### Real-World Impact
- **Observed Cases**: There have been documented incidents where attackers used 
the CSE to deploy cryptocurrency miners across multiple customer environments by 
referencing a malicious script hosted on a public GitHub repository.
- **Scope of Access**: This technique is not limited to individual VMs; it can be 
used on VM scale sets and Azure ARC-managed resources, amplifying the potential impact.
- **No Network Barriers**: The attack is effective regardless of the VM’s network 
security group settings or firewall rules, as it leverages the Azure management plane.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Execution |
| Surface | Azure, Windows, Linux, Azure::Compute::Virtual Machines, AWS::Storage, Orchestration::Kubernetes, Web Servers, Serverless, Application Layer::HTTP, AWS::Compute::EC2, Kerberos, Log Management |
| ATT&CK | [`T1555`](https://attack.mitre.org/techniques/T1555) Credentials from Password Stores<br>[`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application<br>[`T1204`](https://attack.mitre.org/techniques/T1204) User Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must have an Azure role that grants the ability to write or deploy custom 
script extensions on virtual machines.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Malicious container image<br>deployed +2"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Persistence with Azure<br>Automanage Machine<br>Configuration +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Cloud IAM role assumption<br>+3"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+4"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc11,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Lose Capabilities<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Business disruption |
| Leverage | Elevation of privilege<br>Information Disclosure<br>Infrastructure Compromise<br>Tampering<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| AWS::Storage | AWS storage services |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Web Servers | HTTP servers and reverse proxies |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| Kerberos | Kerberos network authentication protocol |
| Log Management | Dedicated log management and log aggregation solutions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1204`](https://attack.mitre.org/techniques/T1204) | User Execution | Execution | *No rule* | An adversary may rely upon specific actions by a user in order to gain execution. |
| [`T1555`](https://attack.mitre.org/techniques/T1555) | Credentials from Password Stores | Credential Access | *No rule* | Adversaries may search for common password storage locations to obtain user credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Code execution via custom script extensions in Azure
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Role<br>Information"}}
        thr7{{"Azure - Gather Resource<br>Data"}}
        thr11{{"Azure - Gather Application<br>Information"}}
        thr12{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr17{{"Malicious container image<br>deployed"}}
        thr32{{"Spearphishing Link"}}
        thr33{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr6{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr9{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr22{{"Azure - App registration<br>persistence"}}
        thr29{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr26{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr4{{"Cloud IAM role assumption"}}
        thr14{{"Azure - Principal<br>Impersonation"}}
        thr21{{"Azure AD Connect abuse"}}
        thr30{{"Azure app registration -<br>privilege escalation"}}
    end
    subgraph lane6["Execution"]
        thr1{{"Code execution via custom<br>script extensions in Azure"}}
        thr5{{"Azure - Managed Device<br>Scripting"}}
        thr15{{"Azure - Unmanaged<br>Scripting"}}
        thr16{{"Azure - Virtual Machine<br>Scripting"}}
        thr23{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr13{{"Azure - Steal Service<br>Principal Certificate"}}
        thr18{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr20{{"MFA Bypass Techniques"}}
        thr24{{"Ghost logins attempts"}}
    end
    subgraph lane8["Lateral Movement"]
        thr3{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr19{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr31{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr25{{"Azure - Hijack Entra ID<br>Applications"}}
        thr28{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr10{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr27{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr5 -->|"precedes"| thr1
    thr5 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr5
    thr7 -->|"precedes"| thr5
    thr8 -->|"precedes"| thr5
    thr9 -->|"precedes"| thr1
    thr9 -->|"precedes"| thr8
    thr9 -->|"precedes"| thr6
    thr9 -->|"precedes"| thr10
    thr9 -.->|"enabled"| thr11
    thr9 -.->|"enabled"| thr7
    thr9 -.->|"enabled"| thr12
    thr13 -->|"precedes"| thr1
    thr13 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr13
    thr7 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr13
    thr13 -.->|"enabled"| thr14
    thr13 -.->|"enabled"| thr12
    thr13 -.->|"enabled"| thr3
    thr15 -->|"precedes"| thr1
    thr15 -->|"precedes"| thr6
    thr15 -->|"precedes"| thr10
    thr2 -->|"precedes"| thr15
    thr7 -->|"precedes"| thr15
    thr8 -->|"precedes"| thr15
    thr16 -->|"precedes"| thr1
    thr16 -->|"precedes"| thr6
    thr16 -->|"precedes"| thr10
    thr16 -->|"precedes"| thr17
    thr2 -->|"precedes"| thr16
    thr7 -->|"precedes"| thr16
    thr8 -->|"precedes"| thr16
    thr18 -->|"precedes"| thr7
    thr19 -->|"precedes"| thr7
    thr20 ==>|"implemented"| thr18
    thr8 -->|"precedes"| thr3
    thr8 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr21
    thr8 -->|"precedes"| thr22
    thr8 -->|"precedes"| thr23
    thr8 -->|"precedes"| thr24
    thr8 -->|"precedes"| thr25
    thr8 -->|"precedes"| thr26
    thr8 -->|"precedes"| thr27
    thr8 -->|"precedes"| thr28
    thr8 -->|"precedes"| thr29
    thr8 -->|"precedes"| thr6
    thr21 -.->|"enabled"| thr8
    thr30 -->|"precedes"| thr22
    thr30 -.->|"enabled"| thr14
    thr30 -.->|"enabled"| thr8
    thr30 -.->|"enabled"| thr11
    thr14 -->|"precedes"| thr8
    thr14 -->|"precedes"| thr11
    thr20 ==>|"implemented"| thr24
    thr11 -.->|"enabled"| thr2
    thr11 -.->|"enabled"| thr12
    thr31 -.->|"enabled"| thr11
    thr32 -->|"precedes"| thr12
    thr33 -->|"precedes"| thr12
    thr1 -.->|"enabled"| thr2
    thr1 -.->|"enabled"| thr8
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33 threat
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
| `enabled` | [Azure - Gather Role Information](azure-gather-role-information.md) | support | Adversaries need to identify privileged accounts and misconfigured role assignments that can be exploited for privilege escalation. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.netspi.com/blog/technical-blog/cloud-pentesting/attacking-azure-with-custom-script-extensions/](https://www.netspi.com/blog/technical-blog/cloud-pentesting/attacking-azure-with-custom-script-extensions/) |
| Public | 2 | [https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-windows](https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-windows) |
| Public | 3 | [https://blog.pwnedlabs.io/diving-deep-into-azure-vm-attack-vectors](https://blog.pwnedlabs.io/diving-deep-into-azure-vm-attack-vectors) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `61ddc240-e5a6-4ca8-ae77-6b471b498913` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2025-05-15` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
