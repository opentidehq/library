[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Policy with DeployIfNotExists definition

*Threat vector · `threat::1.1` · version 1 · modified 2025-09-29 · TLP:CLEAR*

The following threat vector, let attackers maintain long-term access or
facilitate further exploitation. 

### Example Attack Scenario

An attacker with sufficient permissions in an Azure tenant creates or modifies 
an Azure Policy using the `DeployIfNotExists` policy definition. This policy is
engineered to deploy a malicious resource (e.g., a virtual machine extension,
a role assignment, or a script backdoor) whenever certain conditions are met, 
such as new VMs being provisioned. The attacker also triggers remediation so
the malicious payload is retroactively deployed to existing resources in scope.  

For example, the attacker could use Azure Policy to automatically grant their
account or service principal administrative permissions on every new or existing
VM, or silently disable logging and monitoring across sensitive assets to evade
detection.

### Attack Goals and Impact

The objective is to enable persistent access or privilege escalation by leveraging 
Azure's orchestration and policy automation features. Typical goals include:
- Establishing backdoors in affected resources (VMs, service principals, databases) 
for repeated covert access.
- Modifying logging, auditing, or security configurations to avoid detection (for 
instance, disabling Azure Activity Logs for specific assets).
- Automatically re-applying attacker-controlled changes whenever the legitimate 
administrator attempts remediation or, through continuous policy enforcement, on 
every new resource.
- Assigning additional permissions, modifying access control lists, or deploying 
malware through policy-triggered tasks.
The impact is broad, enabling attackers to maintain long-term access with minimal 
operational footprint, bypass typical monitoring controls, manipulate resources 
at scale, and orchestrate further attack stages (such as lateral movement or
privilege escalation).

### Attack Flow and Methodology

The typical attacker workflow follows these steps:

- **Policy Creation/Modification**: A new policy is created, or an existing one 
is modified, with a "DeployIfNotExists" or similarly reactive definition. The definition 
specifies a payload—such as deploying a VM extension, custom script, role assignment, 
or other resource manipulation—that achieves the persistence goal.
- **Scope Assignment**: The attacker assigns the malicious policy to targeted scopes 
(resource groups, subscriptions, or management groups) to maximize coverage and effect.
- **Remediation Triggering**: Remediation is kicked off so policy enforcement is 
applied to existing resources—retrospectively deploying the backdoor.
- **Continuous Enforcement**: As policy is automatically enforced, every future 
resource creation or update within scope will bear the attacker's payload—ensuring 
persistence and stealth.
- **Evading Detection**: The attacker may also configure policies to weaken monitoring, 
disable security logging, or only target specific assets to avoid suspicion and discovery.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Orchestration::Kubernetes, Azure::Compute::Virtual Machines, Serverless |
| ATT&CK | [`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1578`](https://attack.mitre.org/techniques/T1578) Modify Cloud Compute Infrastructure |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries identifies existing policy and permissions landscape,
acquiring sufficient privileges over Azure Policy management and
remediation.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Application<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>this threat"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +3"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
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
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Spoofing<br>Tampering<br>Repudiation<br>Information Disclosure<br>Elevation of privilege<br>Modify configuration | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |
| [`T1578`](https://attack.mitre.org/techniques/T1578) | Modify Cloud Compute Infrastructure | Defense Impairment | *No rule* | An adversary may attempt to modify a cloud account's compute service infrastructure to evade defenses. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Policy with DeployIfNotExists definition
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr6{{"Azure - Gather Application<br>Information"}}
        thr7{{"Azure - Gather Resource<br>Data"}}
        thr8{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr23{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr26{{"Spearphishing Link"}}
        thr27{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr1{{"Azure - Policy with<br>DeployIfNotExists<br>definition"}}
        thr4{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr12{{"Azure - App registration<br>persistence"}}
        thr19{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr16{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr11{{"Azure AD Connect abuse"}}
        thr21{{"Azure app registration -<br>privilege escalation"}}
        thr22{{"Azure - Principal<br>Impersonation"}}
        thr25{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr3{{"Code execution via custom<br>script extensions in Azure"}}
        thr13{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr2{{"Azure - Valid Credentials"}}
        thr10{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr14{{"Ghost logins attempts"}}
        thr20{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr9{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr24{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr28{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr15{{"Azure - Hijack Entra ID<br>Applications"}}
        thr18{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr5{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr17{{"MS 365 admin compromised<br>account"}}
    thr1 -->|"precedes"| thr2
    thr1 -->|"precedes"| thr3
    thr1 -->|"precedes"| thr4
    thr1 -->|"precedes"| thr5
    thr1 -.->|"enabled"| thr6
    thr1 -.->|"enabled"| thr7
    thr1 -.->|"enabled"| thr8
    thr2 -->|"precedes"| thr9
    thr2 -->|"precedes"| thr10
    thr2 -->|"precedes"| thr11
    thr2 -->|"precedes"| thr12
    thr2 -->|"precedes"| thr13
    thr2 -->|"precedes"| thr14
    thr2 -->|"precedes"| thr15
    thr2 -->|"precedes"| thr16
    thr2 -->|"precedes"| thr17
    thr2 -->|"precedes"| thr18
    thr2 -->|"precedes"| thr19
    thr2 -->|"precedes"| thr4
    thr20 ==>|"implemented"| thr10
    thr11 -.->|"enabled"| thr2
    thr21 -->|"precedes"| thr12
    thr21 -.->|"enabled"| thr22
    thr21 -.->|"enabled"| thr2
    thr21 -.->|"enabled"| thr6
    thr22 -->|"precedes"| thr2
    thr22 -->|"precedes"| thr6
    thr20 ==>|"implemented"| thr14
    thr6 -.->|"enabled"| thr23
    thr6 -.->|"enabled"| thr8
    thr24 -.->|"enabled"| thr6
    thr23 -->|"precedes"| thr9
    thr23 -->|"precedes"| thr3
    thr23 -->|"precedes"| thr25
    thr3 -.->|"enabled"| thr23
    thr3 -.->|"enabled"| thr2
    thr26 -->|"precedes"| thr8
    thr27 -->|"precedes"| thr8
    thr10 -->|"precedes"| thr7
    thr28 -->|"precedes"| thr7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28 threat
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
| `precedes` | [Azure - Valid Credentials](azure-valid-credentials.md) | sequence | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Gather Application Information](azure-gather-application-information.md) | support | Adversaries obtain minimal access (often as a standard user or via an external account) in the target Azure AD tenant, then utilizes API endpoints and tools, such as Azure CLI, PowerShell modules (e.g., MSOnline, Microsoft.Graph), or custom scripts, to list all registered applications. |
| `precedes` | [Code execution via custom script extensions in Azure](code-execution-via-custom-script-extensions-in-azure.md) | sequence | Adversaries must have an Azure role that grants the ability to write or deploy custom script extensions on virtual machines. |
| `precedes` | [Persistence with Azure Automanage Machine Configuration](persistence-with-azure-automanage-machine-configuration.md) | sequence | The adversary needs the owner access role on the targeted Azure subscription to apply the Azure Policy and grant permissions for the system-managed identities. |
| `precedes` | [Collecting sensitive information via custom script extensions](collecting-sensitive-information-via-custom-script-extensions.md) | sequence | Attackers need to gain access to an Azure account with the Virtual Machine Contributor role (or equivalent) can use custom script extensions to execute arbitrary code as SYSTEM or root on VMs. |
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | support | Attackers need to establish an initial presence within the target environment, in order to gather sufficient permissions to execute the data collection tools. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://cloudbrothers.info/azure-persistence-azure-policy-guest-configuration/](https://cloudbrothers.info/azure-persistence-azure-policy-guest-configuration/) |
| Public | 2 | [https://securitylabs.datadoghq.com/articles/azure-policy-privilege-escalation/](https://securitylabs.datadoghq.com/articles/azure-policy-privilege-escalation/) |
| Public | 3 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Persistence/Persistence/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Persistence/Persistence/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `37f24c48-4a38-4682-aa76-5845ed2d6890` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2025-09-29` |
| Modified | `2025-09-29` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
