[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Gather Role Information

*Threat vector · `threat::1.1` · version 2 · modified 2025-09-04 · TLP:CLEAR*

The "Gather Role Information" refers to an adversary's effort to enumerate and obtain 
details about roles, role assignments, and the privileges associated with specific 
accounts or applications within Azure Active Directory (AAD) and Azure Resource 
Manager environments. This reconnaissance phase is foundational, setting up future 
attacks by mapping out who can do what within the Azure estate.

#### Example Attack Scenario

An attacker gains access to a compromised low-privilege user account in an Azure tenant. 
Leveraging their access, the adversary initiates API and portal queries to enumerate 
all directory roles, their descriptions, nested role assignments, and identify which 
users or service principals hold elevated privileges (like Global Administrator, 
Application Admin, or Contributor). 

For example, the attacker uses available Microsoft Graph API permissions like `microsoft.directory/roleAssignments/standard/read` 
or `microsoft.directory/directoryRoles/members/read` to extract:
- A listing of all roles within the tenant.
- The users/groups assigned to these roles.
- The service principals and applications with privileged roles.

With this intelligence, the attacker pinpoints accounts with standing access to 
sensitive resources, cloud infrastructure, or the ability to modify security controls. 
This information enables them to focus follow-on attacks (such as phishing, lateral movement, 
privilege escalation, or controlling cloud resources) on the most impactful targets.

#### Attack Goals and Impact

**Attack Goals:**
- **Enumerate privileged accounts:** Learn which identities have administrator or 
other elevated roles.
- **Understand role-based access controls:** Discover which roles are assigned to 
cloud workloads, services, and third-party integrations.
- **Map the privilege model:** Identify paths to escalate privileges or move laterally 
within the tenant.
- **Target specific high-value accounts:** Single out accounts or service principals 
most beneficial for further attack phases.

**Impact:**
- **Precision in follow-on attacks:** Enables highly targeted privilege escalation, 
persistence, or data exfiltration.
- **Facilitates credential theft or misuse:** Attackers concentrate phishing, token theft, 
or abuse on users who can cause maximum damage.
- **Exposure of sensitive information:** Mapping out service principals, applications, 
and their privileges may reveal misconfigurations or vulnerabilities exploitable 
for direct access to business-critical resources.
- **Reduces attacker effort:** By understanding the privilege hierarchy, attackers 
avoid unnecessary noise and maximize their effectiveness.

#### Attack Flow and Methodology

1. **Access Acquisition:**
  - Attacker obtains valid credentials or API access (even with limited privileges) within the Azure tenant.

2. **Role Enumeration:**
  - Uses Microsoft Graph, AzureAD, or Azure Resource Management APIs/portals to 
  list all directory roles (`directoryRoles/standard/read`), their descriptions, 
  and their associated members.
  - Specifically requests assignments (`roleAssignments/standard/read`) and membership 
  lists to correlate identities with roles.

3. **Correlation and Mapping:**
  - Maps users, groups, applications, and service principals to their assigned roles.
  - Correlates admin accounts, app owners, and standing access roles across different 
  Azure resources or subscriptions.

4. **Analysis:**
  - Analyzes output to spot high-privilege accounts (e.g., Global Admin, Owner, Contributor), 
  and applications with dangerous permissions.
  - May additionally search for legacy, orphaned, or misconfigured roles to exploit 
  gaps in security controls.

5. **Preparation for Exploitation:**
  - Prepares to exploit the gathered intelligence, such as launching spear-phishing 
  campaigns specifically targeting privileged users, leveraging known vulnerabilities 
  in third-party applications, or planning lateral movement towards sensitive workloads.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Reconnaissance |
| Surface | Azure, Azure::Security::Entra ID, Entra ID, AWS::Storage, Orchestration::Kubernetes, Web Servers, Azure::Compute::Virtual Machines, Serverless, Application Layer::HTTP, Kerberos, Active Directory |
| Actors | [Enterprise] HEXANE, LAPSUS, Volt Typhoon |
| ATT&CK | [`T1591.004`](https://attack.mitre.org/techniques/T1591/004) Gather Victim Org Information: Identify Roles<br>[`T1087.002`](https://attack.mitre.org/techniques/T1087/002) Account Discovery: Domain Account<br>[`T1589.001`](https://attack.mitre.org/techniques/T1589/001) Gather Victim Identity Information: Credentials<br>[`T1482`](https://attack.mitre.org/techniques/T1482) Domain Trust Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need to identify privileged accounts and misconfigured role assignments 
that can be exploited for privilege escalation.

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
        kc11(["Privilege Escalation<br>Azure - Elevated Access<br>Toggle +5"])
        kc12(["Execution<br>Azure - Managed Device<br>Scripting +5"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+5"])
        kc14(["Lateral Movement<br>Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>Azure - Backup Delete"])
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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption |
| Leverage | Information Disclosure<br>Elevation of privilege<br>Tampering<br>Spoofing | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| AWS::Storage | AWS storage services |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Web Servers | HTTP servers and reverse proxies |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Kerberos | Kerberos network authentication protocol |
| Active Directory | Microsoft Active Directory on-premises directory services |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] HEXANE](https://attack.mitre.org/groups/G1001)<br>*also Lyceum, Siamesekitten, Spirlin* | `att&ck::G1001` | att&ck | [HEXANE](https://attack.mitre.org/groups/G1001) is a cyber espionage threat group that has targeted oil & gas, telecommunications, aviation, and internet service provider organizations since at least 2017. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |
| Volt Typhoon | `misp::f02679fa-5e85-4050-8eb5-c2677d93306f` | misp | [Microsoft] Volt Typhoon, a state-sponsored actor based in China that typically focuses on espionage and information gathering. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1589.001`](https://attack.mitre.org/techniques/T1589/001) | Gather Victim Identity Information: Credentials | Reconnaissance | *No rule* | Adversaries may gather credentials that can be used during targeting. |
| [`T1591.004`](https://attack.mitre.org/techniques/T1591/004) | Gather Victim Org Information: Identify Roles | Reconnaissance | *No rule* | Adversaries may gather information about identities and roles within the victim organization that can be used during targeting. |
| [`T1087.002`](https://attack.mitre.org/techniques/T1087/002) | Account Discovery: Domain Account | Discovery | *No rule* | Adversaries may attempt to get a listing of domain accounts. |
| [`T1482`](https://attack.mitre.org/techniques/T1482) | Domain Trust Discovery | Discovery | *No rule* | Adversaries may attempt to gather information on domain trust relationships that may be used to identify lateral movement opportunities in Windows multi-domain/forest environments. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Gather Role Information
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"Azure - Gather Role<br>Information"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr4{{"Azure - Gather User<br>Information"}}
        thr6{{"Azure - Gather Application<br>Information"}}
        thr7{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr23{{"Malicious container image<br>deployed"}}
        thr27{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr29{{"Social engineering attack<br>using Microsoft Teams"}}
        thr30{{"Spearphishing Attachment"}}
        thr31{{"Spearphishing Link"}}
    end
    subgraph lane3["Social Engineering"]
        thr28{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr13{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr33{{"Azure - App registration<br>persistence"}}
        thr34{{"Azure - Key Vault<br>persistence"}}
        thr42{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane5["Command & Control"]
        thr39{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr5{{"Azure - Elevated Access<br>Toggle"}}
        thr9{{"Azure app registration -<br>privilege escalation"}}
        thr14{{"Azure - Privileged<br>Identity Management Role"}}
        thr15{{"Cloud IAM role assumption"}}
        thr18{{"Azure - Principal<br>Impersonation"}}
        thr35{{"Azure AD Connect abuse"}}
    end
    subgraph lane7["Execution"]
        thr10{{"Azure - Managed Device<br>Scripting"}}
        thr12{{"Code execution via custom<br>script extensions in Azure"}}
        thr16{{"Scheduled task creation<br>using Azure CloudShell"}}
        thr20{{"Azure - Unmanaged<br>Scripting"}}
        thr22{{"Azure - Virtual Machine<br>Scripting"}}
        thr36{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane8["Credential Access"]
        thr11{{"Azure - Valid Credentials"}}
        thr17{{"Azure - Steal Service<br>Principal Certificate"}}
        thr24{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr26{{"MFA Bypass Techniques"}}
        thr32{{"SIM-card swapping"}}
        thr37{{"Ghost logins attempts"}}
    end
    subgraph lane9["Lateral Movement"]
        thr8{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr19{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr25{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane10["Collection"]
        thr38{{"Azure - Hijack Entra ID<br>Applications"}}
        thr41{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr2{{"Azure - Backup Delete"}}
    end
    thr21{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr40{{"MS 365 admin compromised<br>account"}}
    thr2 -.->|"enabled"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr6 -.->|"enabled"| thr1
    thr6 -.->|"enabled"| thr7
    thr8 -.->|"enabled"| thr6
    thr9 -.->|"enabled"| thr6
    thr1 -->|"precedes"| thr10
    thr3 -->|"precedes"| thr10
    thr11 -->|"precedes"| thr10
    thr10 -->|"precedes"| thr12
    thr10 -->|"precedes"| thr13
    thr1 -->|"precedes"| thr14
    thr3 -->|"precedes"| thr14
    thr14 -->|"precedes"| thr15
    thr14 -->|"precedes"| thr16
    thr1 -->|"precedes"| thr17
    thr3 -->|"precedes"| thr17
    thr11 -->|"precedes"| thr17
    thr17 -->|"precedes"| thr12
    thr17 -->|"precedes"| thr13
    thr17 -.->|"enabled"| thr18
    thr17 -.->|"enabled"| thr7
    thr17 -.->|"enabled"| thr19
    thr1 -->|"precedes"| thr20
    thr3 -->|"precedes"| thr20
    thr11 -->|"precedes"| thr20
    thr20 -->|"precedes"| thr12
    thr20 -->|"precedes"| thr13
    thr20 -->|"precedes"| thr21
    thr1 -->|"precedes"| thr22
    thr3 -->|"precedes"| thr22
    thr11 -->|"precedes"| thr22
    thr22 -->|"precedes"| thr12
    thr22 -->|"precedes"| thr13
    thr22 -->|"precedes"| thr21
    thr22 -->|"precedes"| thr23
    thr12 -.->|"enabled"| thr1
    thr12 -.->|"enabled"| thr11
    thr24 -->|"precedes"| thr3
    thr25 -->|"precedes"| thr3
    thr26 ==>|"implemented"| thr24
    thr27 -->|"precedes"| thr4
    thr28 -->|"precedes"| thr4
    thr29 -->|"precedes"| thr4
    thr30 ==>|"implemented"| thr27
    thr28 -->|"precedes"| thr31
    thr28 -->|"precedes"| thr30
    thr28 -->|"precedes"| thr32
    thr26 ==>|"implemented"| thr32
    thr4 -->|"precedes"| thr5
    thr11 -->|"precedes"| thr5
    thr5 -->|"precedes"| thr33
    thr5 -->|"precedes"| thr34
    thr11 -->|"precedes"| thr19
    thr11 -->|"precedes"| thr24
    thr11 -->|"precedes"| thr35
    thr11 -->|"precedes"| thr33
    thr11 -->|"precedes"| thr36
    thr11 -->|"precedes"| thr37
    thr11 -->|"precedes"| thr38
    thr11 -->|"precedes"| thr39
    thr11 -->|"precedes"| thr40
    thr11 -->|"precedes"| thr41
    thr11 -->|"precedes"| thr42
    thr11 -->|"precedes"| thr13
    thr35 -.->|"enabled"| thr11
    thr9 -->|"precedes"| thr33
    thr9 -.->|"enabled"| thr18
    thr9 -.->|"enabled"| thr11
    thr18 -->|"precedes"| thr11
    thr18 -->|"precedes"| thr6
    thr26 ==>|"implemented"| thr37
    thr31 -->|"precedes"| thr7
    thr30 -->|"precedes"| thr7
    thr1 -->|"precedes"| thr19
    thr1 -->|"precedes"| thr12
    thr1 -->|"precedes"| thr15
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
| `precedes` | [Addition of credentials to OAuth applications and service principals](addition-of-credentials-to-oauth-applications-and-service-principals.md) | sequence | An adversary may obtain information about a role within Azure AD or within Azure Resource Manager. |
| `precedes` | [Code execution via custom script extensions in Azure](code-execution-via-custom-script-extensions-in-azure.md) | sequence | An adversary may obtain information about a role within Azure AD or within Azure Resource Manager. |
| `precedes` | [Cloud IAM role assumption](cloud-iam-role-assumption.md) | sequence | An adversary may obtain information about a role within Azure AD or within Azure Resource Manager. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT106/AZT106/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Reconnaissance/AZT106/AZT106/) |
| Public | 2 | [https://posts.specterops.io/attacking-azure-azure-ad-and-introducing-powerzure-ca70b330511a](https://posts.specterops.io/attacking-azure-azure-ad-and-introducing-powerzure-ca70b330511a) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `140907eb-c9fb-4330-9d71-656422388b2b` |
| Schema | `threat::1.1` |
| Version | `2` |
| Created | `2025-08-05` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
