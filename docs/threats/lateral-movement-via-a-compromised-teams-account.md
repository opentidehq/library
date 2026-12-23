[Catalogue](../README.md) / [Threat vectors](README.md)

# Lateral movement via a compromised Teams account

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-01 · TLP:CLEAR*

Lateral movement refers to attackers exploiting compromised accounts or systems 
to navigate through a network and gain access to sensitive resources. In the context 
of Microsoft Teams, attackers leverage its collaboration features and integrations 
to move laterally within an organization environment. Here are the main techniques 
and risks associated with this threat:    

### How Attackers Exploit Teams for Lateral Movement
1. **Compromised Accounts**  
  - Attackers gain access to low-privileged Teams accounts through phishing or 
  credential theft. These accounts are then used to impersonate trusted users and 
  escalate privileges.
  - Sensitive credentials stored on shared systems can be exploited for lateral moves.    

2. **File Sharing Abuse**  
  - Malicious files (e.g., malware-laden executables or scripts) are distributed 
  through Teams chats or channels, targeting internal users.  
  - These files can auto-execute or trick users into running them, enabling attackers 
  to infect other systems.    

3. **Federated Trust Exploitation**  
  - Misconfigured external access settings allow attackers from federated tenants 
  to infiltrate and move laterally between organizations.    

4. **Remote Execution Tools**  
  - Attackers use Teams-integrated tools like Quick Assist or remote desktop protocols 
  (RDP) to execute commands on other systems, furthering their movement.    

5. **Credential Theft Techniques**  
  - Methods like Pass-the-Hash (PtH) or Pass-the-Ticket (PtT) are used to steal 
  authentication data from compromised systems, enabling attackers to impersonate 
  users across the network.    

### Risks of Lateral Movement via Teams
- **Domain Compromise**: Attackers can move towards domain controllers by exploiting 
stored credentials or misconfigurations.
- **Sensitive Data Access**: Lateral movement enables access to high-value assets 
such as financial records, intellectual property, or administrative accounts.
- **Stealthy Operations**: Native tools and legitimate credentials make detection 
harder, as malicious actions appear normal in audit logs.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Lateral Movement |
| Surface | Windows, Microsoft::Teams, Windows::Desktop, File Sharing, Remote Access, Azure::Compute::Virtual Machines |
| ATT&CK | [`T1210`](https://attack.mitre.org/techniques/T1210) Exploitation of Remote Services<br>[`T1534`](https://attack.mitre.org/techniques/T1534) Internal Spearphishing<br>[`T1570`](https://attack.mitre.org/techniques/T1570) Lateral Tool Transfer<br>[`T1563`](https://attack.mitre.org/techniques/T1563) Remote Service Session Hijacking<br>[`T1550`](https://attack.mitre.org/techniques/T1550) Use Alternate Authentication Material |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries through different means, they need to compromise an account in order 
to be able to carry out lateral movement.

**Kill chain** (phase 14 of 18, stage Network Propagation): … Execution → Credential Access → **Lateral Movement** → Collection → Exfiltration …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Social engineering attack<br>using Microsoft Teams +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>Abuse of Microsoft Office<br>Applications"])
        kc13(["Credential Access"])
        kc14(["Lateral Movement<br>this threat"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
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
    class kc14 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc14 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3,kc12 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Impairement<br>IP Loss<br>Nuisance | Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Dwelling<br>Elevation of privilege<br>Spoofing<br>Information Disclosure | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Lateral Movement | Techniques that enable an adversary to horizontally access and control other remote systems. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Teams | Microsoft Teams communication and collaboration platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| File Sharing | Cloud file sharing and storage services |
| Remote Access | Remote access solutions (non-VPN) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1210`](https://attack.mitre.org/techniques/T1210) | Exploitation of Remote Services | Lateral Movement | *No rule* | Adversaries may exploit remote services to gain unauthorized access to internal systems once inside of a network. |
| [`T1534`](https://attack.mitre.org/techniques/T1534) | Internal Spearphishing | Lateral Movement | *No rule* | After they already have access to accounts or systems within the environment, adversaries may use internal spearphishing to gain access to additional information or compromise other users within the same organization. |
| [`T1550`](https://attack.mitre.org/techniques/T1550) | Use Alternate Authentication Material | Lateral Movement | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may use alternate authentication material, such as password hashes, Kerberos tickets, and application access tokens, in order to move laterally within an environment and bypass normal system access controls. |
| [`T1563`](https://attack.mitre.org/techniques/T1563) | Remote Service Session Hijacking | Lateral Movement | *No rule* | Adversaries may take control of preexisting sessions with remote services to move laterally in an environment. |
| [`T1570`](https://attack.mitre.org/techniques/T1570) | Lateral Tool Transfer | Lateral Movement | *No rule* | Adversaries may transfer tools or other files between systems in a compromised environment. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Lateral movement via a compromised Teams account
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Social engineering attack<br>using Microsoft Teams"}}
        thr4{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Execution"]
        thr3{{"Abuse of Microsoft Office<br>Applications"}}
    end
    subgraph lane3["Lateral Movement"]
        thr1{{"Lateral movement via a<br>compromised Teams account"}}
    end
    thr2 -->|"precedes"| thr1
    thr3 -.->|"enabled"| thr1
    thr4 -->|"precedes"| thr3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Social engineering attack using Microsoft Teams](social-engineering-attack-using-microsoft-teams.md) | sequence | Adversaries are using compromised Microsoft 365 tenants to create technical support-themed domains and send tech support lures via Microsoft Teams, attempting to trick users of the targeted organizations using social engineering. |
| `enabling` | [Abuse of Microsoft Office Applications](abuse-of-microsoft-office-applications.md) | support | Can be a factor that allows attackers to use credential theft and lateral mobility techniques, as Microsoft Office applications can be used to share malicious files and gain access to Teams accounts. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.csoonline.com/article/575349/researchers-show-ways-to-abuse-microsoft-teams-accounts-for-lateral-movement.html](https://www.csoonline.com/article/575349/researchers-show-ways-to-abuse-microsoft-teams-accounts-for-lateral-movement.html) |
| Public | 2 | [https://learn.microsoft.com/en-us/defender-for-identity/understand-lateral-movement-paths](https://learn.microsoft.com/en-us/defender-for-identity/understand-lateral-movement-paths) |
| Public | 3 | [https://www.linkedin.com/pulse/attackers-leveraging-microsoft-teams-defaults-quick-assist-p1u5c](https://www.linkedin.com/pulse/attackers-leveraging-microsoft-teams-defaults-quick-assist-p1u5c) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `cc9003f7-a9e3-4407-a1ca-d514af469787` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-01` |
| Modified | `2025-04-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
