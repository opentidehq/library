[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Privileged Identity Management Role

*Threat vector · `threat::1.1` · version 3 · modified 2025-09-08 · TLP:CLEAR*

The threat vector describes the risk that an adversary may escalate privileges by 
abusing Privileged Identity Management (PIM) assignments or role activation features 
within Azure Active Directory. PIM is designed to provide just-in-time and approval-based 
access to highly privileged roles (e.g., Global Administrator, Owner), instead of 
permanent assignment. However, if misconfigured or insufficiently monitored, PIM 
itself can become an avenue for privilege escalation attacks.

### Example Attack Scenario

An attacker gains access to a regular Azure AD user account that is configured as 
eligible for privileged role activation (such as Global Administrator) through PIM. 
The attacker then activates the privileged role via Azure AD PIM, immediately acquiring 
elevated permissions. This could be done by interacting with Azure Graph API endpoints 
to trigger role eligibility schedules and activations, such as:

- `GET https://graph.microsoft.com/beta/roleManagement/directory/roleEligibilitySchedules/{id}`
- `GET https://management.azure.com/{scope}/providers/Microsoft.Authorization/roleEligibilityScheduleRequests/{roleEligibilityScheduleRequestName}?api-version=2020-10-01`

The attacker uses the newly gained privileges to:
- Add themselves or an accomplice as a permanent or eligible member for other privileged roles.
- Carry out further attacks with escalated access.[1]

### Attack Goals and Impact

The main goals of abusing a PIM role assignment include:
- **Persistence:** Staying undetected with elevated privileges for longer periods.
- **Privilege Escalation:** Obtaining admin-level access across Azure AD and resources.
- **Manipulation and Control:** Modifying security controls, configurations, or resource 
access to facilitate lateral movement, data theft, or additional attacks.[3][1]
- **Data Breach and Resource Manipulation:** Exfiltration of sensitive data or disruption 
of critical services.

The impact can include unauthorized administrative actions, permanent backdoors 
via modified role assignments, data breaches, and complete compromise of the Azure environment.[4][3][1]

### Attack Flow and Methodology

1. **Reconnaissance:** Identify eligible users or accounts for PIM role activation 
in Azure AD or resources.
2. **Initial Access:** Gain credentials for a user account eligible for PIM role activation.
3. **Activation:** Use Azure AD PIM to activate the privileged role temporarily 
or request permanent assignment, triggering privileges using documented APIs and management endpoints.
4. **Escalation and Manipulation:** Once privileges are obtained:
    - Add or change eligible members in PIM.
    - Modify resource permissions (via `RoleManagement.ReadWrite.Directory`).
    - Abuse elevated access, e.g., create, delete, or alter resources and audit logs.
5. **Persistence:** Maintain administrative access by adding themselves as eligible 
members or scheduling future eligibility.
6. **Detection Evasion:** Exploit gaps in logging or monitoring or tamper with audit 
logs if possible.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Azure, Azure::Security::Entra ID, Entra ID, Application Layer::HTTP, Azure::Compute::Virtual Machines, AWS::Compute::EC2 |
| Actors | [Enterprise] Scattered Spider, LAPSUS, APT29 |
| ATT&CK | [`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1548`](https://attack.mitre.org/techniques/T1548) Abuse Elevation Control Mechanism<br>[`T1543`](https://attack.mitre.org/techniques/T1543) Create or Modify System Process<br>[`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries exploit Azure Privileged Identity Management (PIM) roles by compromising 
accounts eligible for privileged activation or by abusing misconfigured PIM policies.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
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
        kc12(["Execution<br>Scheduled task creation<br>using Azure CloudShell +2"])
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
| Impact | Data Breach<br>IP Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure<br>Modify configuration<br>Modify privileges | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify privileges or permissions |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Scattered Spider](https://attack.mitre.org/groups/G1015)<br>*also Roasted 0ktapus, Octo Tempest, Storm-0875, UNC3944* | `att&ck::G1015` | att&ck | [Scattered Spider](https://attack.mitre.org/groups/G1015) is a native English-speaking cybercriminal group active since at least 2022. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |
| [`T1543`](https://attack.mitre.org/techniques/T1543) | Create or Modify System Process | Persistence, Privilege Escalation | *No rule* | Adversaries may create or modify system-level processes to repeatedly execute malicious payloads as part of persistence. |
| [`T1548`](https://attack.mitre.org/techniques/T1548) | Abuse Elevation Control Mechanism | Privilege Escalation | *No rule* | Adversaries may circumvent mechanisms designed to control privilege elevation to gain higher-level permissions. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Privileged Identity Management Role
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Role<br>Information"}}
        thr3{{"Azure - Gather Resource<br>Data"}}
        thr23{{"Azure - Gather Application<br>Information"}}
        thr24{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr26{{"Spearphishing Link"}}
        thr27{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr11{{"Azure - App registration<br>persistence"}}
        thr18{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr19{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr15{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr1{{"Azure - Privileged<br>Identity Management Role"}}
        thr4{{"Cloud IAM role assumption"}}
        thr10{{"Azure AD Connect abuse"}}
        thr21{{"Azure app registration -<br>privilege escalation"}}
        thr22{{"Azure - Principal<br>Impersonation"}}
    end
    subgraph lane6["Execution"]
        thr5{{"Scheduled task creation<br>using Azure CloudShell"}}
        thr7{{"Code execution via custom<br>script extensions in Azure"}}
        thr12{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr9{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr13{{"Ghost logins attempts"}}
        thr20{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr6{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr25{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr28{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr14{{"Azure - Hijack Entra ID<br>Applications"}}
        thr17{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr16{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    thr1 -->|"precedes"| thr4
    thr1 -->|"precedes"| thr5
    thr2 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr7
    thr2 -->|"precedes"| thr4
    thr7 -.->|"enabled"| thr2
    thr7 -.->|"enabled"| thr8
    thr8 -->|"precedes"| thr6
    thr8 -->|"precedes"| thr9
    thr8 -->|"precedes"| thr10
    thr8 -->|"precedes"| thr11
    thr8 -->|"precedes"| thr12
    thr8 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr14
    thr8 -->|"precedes"| thr15
    thr8 -->|"precedes"| thr16
    thr8 -->|"precedes"| thr17
    thr8 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr19
    thr20 ==>|"implemented"| thr9
    thr10 -.->|"enabled"| thr8
    thr21 -->|"precedes"| thr11
    thr21 -.->|"enabled"| thr22
    thr21 -.->|"enabled"| thr8
    thr21 -.->|"enabled"| thr23
    thr22 -->|"precedes"| thr8
    thr22 -->|"precedes"| thr23
    thr20 ==>|"implemented"| thr13
    thr23 -.->|"enabled"| thr2
    thr23 -.->|"enabled"| thr24
    thr25 -.->|"enabled"| thr23
    thr26 -->|"precedes"| thr24
    thr27 -->|"precedes"| thr24
    thr9 -->|"precedes"| thr3
    thr28 -->|"precedes"| thr3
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
| `succeeds` | [Azure - Gather Role Information](azure-gather-role-information.md) | sequence | Adversaries need to identify privileged accounts and misconfigured role assignments that can be exploited for privilege escalation. |
| `succeeds` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | sequence | An adversary may obtain information and data within a resource. |
| `precedes` | [Cloud IAM role assumption](cloud-iam-role-assumption.md) | sequence | Adversaries will have already compromised some cloud credentials. |
| `precedes` | [Scheduled task creation using Azure CloudShell](scheduled-task-creation-using-azure-cloudshell.md) | sequence | A threat actor has gained control over privileges to create scheduled tasks on a deployed resource using Azure CloudShell either via a browser or the Azure portal. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/PrivilegeEscalation/AZT401/AZT401/](https://microsoft.github.io/Azure-Threat-Research-Matrix/PrivilegeEscalation/AZT401/AZT401/) |
| Public | 2 | [https://www.elastic.co/guide/en/security/current/azure-privilege-identity-management-role-modified.html](https://www.elastic.co/guide/en/security/current/azure-privilege-identity-management-role-modified.html) |
| Public | 3 | [https://research.splunk.com/cloud/952e80d0-e343-439b-83f4-808c3e6fbf2e/](https://research.splunk.com/cloud/952e80d0-e343-439b-83f4-808c3e6fbf2e/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `fa381d6e-92cd-4c96-a340-24df7b21e2b7` |
| Schema | `threat::1.1` |
| Version | `3` |
| Created | `2025-08-20` |
| Modified | `2025-09-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
