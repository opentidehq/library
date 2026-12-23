[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure app registration - privilege escalation

*Threat vector · `threat::1.0` · version 3 · modified 2025-09-08 · TLP:CLEAR*

Azure app registration privilege escalation is a significant threat vector where 
attackers exploit misconfigured or compromised application registrations to gain 
elevated access in Azure environments. This occurs when attackers leverage excessive 
permissions associated with service principals or app registrations to bypass role-based 
access controls (RBAC).

### Key Attack Vectors  
**1. Service Principal Ownership Abuse**  
Owners of Azure applications can modify service principal permissions. For example, 
a user with **Reader** role but ownership of an application could execute commands like:  
```bash
az role assignment create --assignee "[email protected]" --role "Owner" --scope "/subscriptions/Production"
```
This grants **Owner** privileges, enabling resource creation/deletion and further 
role assignments.  

**2. Dangerous API Permissions**  
App registrations with high-privilege Microsoft Graph API permissions pose critical risks:  
- **AppRoleAssignment.ReadWrite.All**: Allows granting admin consent and assigning 
roles like **RoleManagement.ReadWrite.Directory** (enables Global Admin escalation).  
- **Directory.ReadWrite.All**: Permits modifying Azure AD group memberships.  
- **User.ReadWrite.All**: Enables password resets and profile modifications.  

**3. Phishing-Driven Attacks**  
Attackers with a compromised standard user account can:  
1. Register an app with "Accounts in any organizational directory" and phishing redirect URIs.  
2. Configure high-risk Graph API permissions (e.g., *Mail.Read*, *User.Read.All*).  
3. Send phishing links to victims, capturing access tokens via a malicious OAuth server.  

### Exploitation Workflow  
- **Step 1**: Compromise a low-privileged account.  
- **Step 2**: Create or modify an app registration to include dangerous permissions.  
- **Step 3**: Use the app’s client ID/secret to authenticate and execute privileged 
operations (e.g., adding users to admin groups).  
- **Step 4**: Escalate to **Global Admin** via *RoleManagement.ReadWrite.Directory*.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Entra ID, Web Servers, Application Layer::HTTP, Serverless |
| ATT&CK | [`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation<br>[`T1068`](https://attack.mitre.org/techniques/T1068) Exploitation for Privilege Escalation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need access to an identity (user account or service principal) with 
sufficient permissions to create, modify, or assign roles to app registrations or 
service principals.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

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
        kc6(["Persistence<br>Azure - App registration<br>persistence +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>this threat"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+1"])
        kc13(["Credential Access<br>Azure - Service Principal<br>Secret Reveal +4"])
        kc14(["Lateral Movement<br>Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN +1"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Lose Capabilities | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Elevation of privilege<br>Spoofing<br>Tampering<br>Information Disclosure | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |
| [`T1068`](https://attack.mitre.org/techniques/T1068) | Exploitation for Privilege Escalation | Privilege Escalation | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure app registration - privilege escalation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Azure - Gather Application<br>Information"}}
        thr5{{"Azure - Gather Role<br>Information"}}
        thr6{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr8{{"Azure - Gather Victim Data"}}
    end
    subgraph lane2["Delivery"]
        thr25{{"Spearphishing Link"}}
        thr26{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr2{{"Azure - App registration<br>persistence"}}
        thr22{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr23{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr19{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr1{{"Azure app registration -<br>privilege escalation"}}
        thr9{{"Azure - Principal<br>Impersonation"}}
        thr13{{"Cloud IAM role assumption"}}
        thr15{{"Azure AD Connect abuse"}}
    end
    subgraph lane6["Execution"]
        thr12{{"Code execution via custom<br>script extensions in Azure"}}
        thr16{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr7{{"Azure - Service Principal<br>Secret Reveal"}}
        thr10{{"Azure - Valid Credentials"}}
        thr14{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr17{{"Ghost logins attempts"}}
        thr24{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr4{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr11{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
    end
    subgraph lane9["Collection"]
        thr18{{"Azure - Hijack Entra ID<br>Applications"}}
        thr21{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr20{{"MS 365 admin compromised<br>account"}}
    thr1 -->|"precedes"| thr2
    thr1 -.->|"enabled"| thr3
    thr4 -.->|"enabled"| thr3
    thr3 -.->|"enabled"| thr5
    thr3 -.->|"enabled"| thr6
    thr1 -.->|"enabled"| thr7
    thr2 -.->|"enabled"| thr7
    thr7 -.->|"enabled"| thr6
    thr7 -.->|"enabled"| thr8
    thr7 -.->|"enabled"| thr3
    thr7 -.->|"enabled"| thr9
    thr7 ==>|"implemented"| thr10
    thr5 -->|"precedes"| thr11
    thr5 -->|"precedes"| thr12
    thr5 -->|"precedes"| thr13
    thr12 -.->|"enabled"| thr5
    thr12 -.->|"enabled"| thr10
    thr10 -->|"precedes"| thr11
    thr10 -->|"precedes"| thr14
    thr10 -->|"precedes"| thr15
    thr10 -->|"precedes"| thr2
    thr10 -->|"precedes"| thr16
    thr10 -->|"precedes"| thr17
    thr10 -->|"precedes"| thr18
    thr10 -->|"precedes"| thr19
    thr10 -->|"precedes"| thr20
    thr10 -->|"precedes"| thr21
    thr10 -->|"precedes"| thr22
    thr10 -->|"precedes"| thr23
    thr24 ==>|"implemented"| thr14
    thr15 -.->|"enabled"| thr10
    thr24 ==>|"implemented"| thr17
    thr25 -->|"precedes"| thr6
    thr26 -->|"precedes"| thr6
    thr8 -->|"precedes"| thr26
    thr8 -->|"precedes"| thr25
    thr9 -->|"precedes"| thr10
    thr9 -->|"precedes"| thr3
    thr1 -.->|"enabled"| thr9
    thr1 -.->|"enabled"| thr10
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26 threat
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
| `enabled` | [Azure - Principal Impersonation](azure-principal-impersonation.md) | support | Adversaries gains access via phishing, credential stuffing, or exploiting misconfigurations allowing access to an account with application management permissions or to a pipeline that exposes service principal credentials. |
| `enabled` | [Azure - Valid Credentials](azure-valid-credentials.md) | support | Adversaries obtain the username and password of an AzureAD user either through phishing, password spraying, brute-force attacks, or credentials leaked online. |
| `enabled` | [Azure - Gather Application Information](azure-gather-application-information.md) | support | Adversaries obtain minimal access (often as a standard user or via an external account) in the target Azure AD tenant, then utilizes API endpoints and tools, such as Azure CLI, PowerShell modules (e.g., MSOnline, Microsoft.Graph), or custom scripts, to list all registered applications. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://laythchebbi.com/privilege-escalation-using-azure-service-principal/](https://laythchebbi.com/privilege-escalation-using-azure-service-principal/) |
| Public | 2 | [https://www.pimwiddershoven.nl/entry/privilege-escalation-azure-app-registration-microsoft-graph/](https://www.pimwiddershoven.nl/entry/privilege-escalation-azure-app-registration-microsoft-graph/) |
| Public | 3 | [https://www.secura.com/blog/compromising-azure-cloud-through-sensitive-api-permissions](https://www.secura.com/blog/compromising-azure-cloud-through-sensitive-api-permissions) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `c7e260d8-d391-41eb-be1a-7f276c99b383` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2025-05-23` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
