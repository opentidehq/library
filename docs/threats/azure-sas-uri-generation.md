[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - SAS URI Generation

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-11 · TLP:CLEAR*

The following threat vector enables attackers to exfiltrate or manipulate data by 
generating Shared Access Signature (SAS) URIs for Azure resources such as virtual 
machine disks or storage containers, often without authentication or sufficient oversight.

## Example Attack Scenario

An adversary with sufficient Azure permissions compromises a resource (like a VM 
or storage account) and generates an SAS URI for the VM disk or storage container. 
The attacker then uses the generated SAS URI to download or exfiltrate sensitive 
data, such as disk images containing credentials or proprietary information. For 
example, a well-publicized incident involved researchers leaking terabytes of confidential 
data after distributing SAS-protected links with overly broad permissions.

## Attack Goals and Impact

- The key **attack goal** is **data exfiltration** or unauthorized access to sensitive 
data without detection or need for ongoing authentication.
- Attackers can download full VM disks, access entire storage containers, manipulate 
data, or even inject and delete files if permission scopes are broad.
- **Impact** includes extensive data breaches, loss of intellectual property, ransom 
demands, or irreparable harm due to deletion or manipulation of business-critical resources.
- SAS URIs are particularly dangerous because, once generated, they can't be easily 
revoked, and their permissions/duration may be overprovisioned by design or accident.

## Attack Flow and Methodology

1. **Privilege Acquisition**: Attacker gains access to an Azure resource or user 
account with permissions to generate SAS URIs.
2. **SAS Generation**: Using privileged actions (such as 'Microsoft.Compute/disks/beginGetAccess/action' 
for VM disks or 'Microsoft.Storage/storageAccounts/listAccountSas/action' for Storage Accounts), 
the attacker generates a SAS URI for the target resource.
3. **Data Access or Exfiltration**: The attacker uses the SAS URI to access, download, 
modify, or delete data directly, often bypassing logging or security controls if 
not properly monitored.
4. **Persistence and Stealth**: Since SAS URIs can have long or indefinite validity 
periods and are rarely tracked, the attacker maintains ongoing access until the 
token expires or underlying keys are rotated.
5. **Cleanup or Covering Tracks**: In advanced scenarios, the attacker removes evidence 
of token generation and exfiltration or uses the access to establish further persistence 
within the environment.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Impact |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Azure::Compute::Virtual Machines, Orchestration::Kubernetes, Serverless |
| ATT&CK | [`T1537`](https://attack.mitre.org/techniques/T1537) Transfer Data to Cloud Account<br>[`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must gain access to an Azure account or service principal with the required 
permissions (for example, via stolen credentials or overly-permissive roles) to 
generate or obtain SAS tokens for targeted storage resources.

**Kill chain** (phase 17 of 18, stage Action on Objectives): … Collection → Exfiltration → **Impact** → Objectives

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Resource<br>Data +5"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +2"])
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
        kc12(["Execution<br>Azure - Virtual Machine<br>Scripting +2"])
        kc13(["Credential Access<br>Adversary in the Middle<br>phishing sites to bypass<br>MFA +3"])
        kc14(["Lateral Movement<br>Azure - Modify federation<br>trust to accept externally<br>signed tokens +2"])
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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Monetary Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>The vector will directly conduct to loss of value directly impacting the bottom line. |
| Leverage | Information Disclosure<br>Elevation of privilege | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1537`](https://attack.mitre.org/techniques/T1537) | Transfer Data to Cloud Account | Exfiltration | *No rule* | Adversaries may exfiltrate data by transferring the data, including through sharing/syncing and creating backups of cloud environments, to another cloud account they control on the same service. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - SAS URI Generation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Resource<br>Data"}}
        thr3{{"Azure - Storage container<br>reconnaissance"}}
        thr10{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr11{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr25{{"Azure - Gather Application<br>Information"}}
        thr26{{"Azure - Gather Role<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr30{{"Spearphishing Link"}}
        thr31{{"Spearphishing Attachment"}}
        thr33{{"Malicious container image<br>deployed"}}
    end
    subgraph lane3["Persistence"]
        thr14{{"Azure - App registration<br>persistence"}}
        thr21{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr22{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr18{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr13{{"Azure AD Connect abuse"}}
        thr23{{"Azure app registration -<br>privilege escalation"}}
        thr24{{"Azure - Principal<br>Impersonation"}}
        thr29{{"Cloud IAM role assumption"}}
    end
    subgraph lane6["Execution"]
        thr4{{"Azure - Virtual Machine<br>Scripting"}}
        thr15{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr28{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane7["Credential Access"]
        thr5{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr7{{"MFA Bypass Techniques"}}
        thr9{{"Azure - Valid Credentials"}}
        thr16{{"Ghost logins attempts"}}
    end
    subgraph lane8["Lateral Movement"]
        thr6{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr12{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr27{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane9["Collection"]
        thr17{{"Azure - Hijack Entra ID<br>Applications"}}
        thr20{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane10["Impact"]
        thr1{{"Azure - SAS URI Generation"}}
    end
    thr8{{"Azure - Storage account<br>reconnaissance"}}
    thr19{{"MS 365 admin compromised<br>account"}}
    thr32{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr1 ==>|"implemented"| thr2
    thr1 ==>|"implemented"| thr3
    thr1 -.->|"enabled"| thr4
    thr5 -->|"precedes"| thr2
    thr6 -->|"precedes"| thr2
    thr7 ==>|"implemented"| thr5
    thr3 -.->|"enabled"| thr8
    thr3 -.->|"enabled"| thr9
    thr3 -.->|"enabled"| thr2
    thr3 -.->|"enabled"| thr10
    thr8 -.->|"enabled"| thr11
    thr8 -.->|"enabled"| thr9
    thr8 -.->|"enabled"| thr2
    thr8 -.->|"enabled"| thr10
    thr11 -.->|"enabled"| thr8
    thr11 -.->|"enabled"| thr9
    thr11 -.->|"enabled"| thr2
    thr11 -.->|"enabled"| thr10
    thr9 -->|"precedes"| thr12
    thr9 -->|"precedes"| thr5
    thr9 -->|"precedes"| thr13
    thr9 -->|"precedes"| thr14
    thr9 -->|"precedes"| thr15
    thr9 -->|"precedes"| thr16
    thr9 -->|"precedes"| thr17
    thr9 -->|"precedes"| thr18
    thr9 -->|"precedes"| thr19
    thr9 -->|"precedes"| thr20
    thr9 -->|"precedes"| thr21
    thr9 -->|"precedes"| thr22
    thr13 -.->|"enabled"| thr9
    thr23 -->|"precedes"| thr14
    thr23 -.->|"enabled"| thr24
    thr23 -.->|"enabled"| thr9
    thr23 -.->|"enabled"| thr25
    thr24 -->|"precedes"| thr9
    thr24 -->|"precedes"| thr25
    thr7 ==>|"implemented"| thr16
    thr25 -.->|"enabled"| thr26
    thr25 -.->|"enabled"| thr10
    thr27 -.->|"enabled"| thr25
    thr26 -->|"precedes"| thr12
    thr26 -->|"precedes"| thr28
    thr26 -->|"precedes"| thr29
    thr28 -.->|"enabled"| thr26
    thr28 -.->|"enabled"| thr9
    thr30 -->|"precedes"| thr10
    thr31 -->|"precedes"| thr10
    thr26 -->|"precedes"| thr4
    thr2 -->|"precedes"| thr4
    thr9 -->|"precedes"| thr4
    thr4 -->|"precedes"| thr28
    thr4 -->|"precedes"| thr22
    thr4 -->|"precedes"| thr32
    thr4 -->|"precedes"| thr33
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
    style lane10 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implemented` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | atomicity | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `implemented` | [Azure - Storage container reconnaissance](azure-storage-container-reconnaissance.md) | atomicity | Adversaries need to enumerate and discover publicly accessible or misconfigured Azure storage containers by scanning for storage account names and container names, often using automated tools or scripts, to identify open containers that may expose sensitive data. |
| `implemented` | [Azure - Storage container reconnaissance](azure-storage-container-reconnaissance.md) | atomicity | Adversaries need to enumerate and discover publicly accessible or misconfigured Azure storage containers by scanning for storage account names and container names, often using automated tools or scripts, to identify open containers that may expose sensitive data. |
| `enabled` | [Azure - Virtual Machine Scripting](azure-virtual-machine-scripting.md) | support | Through compromised account credentials or misused RBAC permissions, adversaries obtains sufficient access to invoke scripting features (RunCommand, extensions). |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT701/AZT701/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT701/AZT701/) |
| Public | 2 | [https://www.cyngular.com/resource-center/pathways-of-privilege-navigating-secure-access-with-microsoft-azure-sas-uris/](https://www.cyngular.com/resource-center/pathways-of-privilege-navigating-secure-access-with-microsoft-azure-sas-uris/) |
| Public | 3 | [https://www.paloaltonetworks.com/blog/cloud-security/sas-token-abuse-mitigation/](https://www.paloaltonetworks.com/blog/cloud-security/sas-token-abuse-mitigation/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `9edfeee4-63ee-49cc-ab7f-43a7e602ab58` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-11` |
| Modified | `2025-09-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
