[Catalogue](../README.md) / [Threat vectors](README.md)

# Azure - Backup Delete

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-04 · TLP:CLEAR*

The following threat vector involves adversaries deleting backup data from Recovery 
Services Vaults, potentially crippling recovery efforts after a compromise. 

## Example Attack Scenario
Adversaries enumerates available Recovery Services Vaults, discover active backup 
items (e.g., VMs, databases), and execute a "Stop Protection and Delete Backup Data" 
operation. If soft delete is not enabled, or the feature is disabled (potentially 
by compromising Resource Guard or Multi-User Authorization controls), all backup 
data is permanently deleted, leaving no recourse for recovery. In more advanced 
attacks, the attacker may seek to disable soft delete or reduce retention windows 
before initiating full backup deletion to maximize the impact.

## Attack Goals and Impact
- **Goals:** The primary goal is to **destroy backup copies** so that critical systems 
and data cannot be restored after ransomware encryption, destructive attacks, or 
other forms of compromise.
- The attacker may use this method to put added pressure in ransomware attempts, 
making recovery impossible unless a ransom is paid.
- Organizations are left without operational recovery points, leading to prolonged 
outages, potential data loss, financial impact, and reputational harm.
- Disabling "soft delete" or tampering with backup retention extends the risk, as 
it eliminates the safety buffer against accidental or malicious deletion.

## Attack Flow and Methodology

1. List all Recovery Services Vaults and enumerate protected items (VMs, SQL databases, 
file shares, etc.) in the Azure environment.
2. Elevate privileges if needed to gain backup operator or owner roles, sometimes 
by disabling RBAC/MFA controls.
3. - Attempt to disable or reduce protection features such as "Soft Delete" or retention 
  policies—sometimes by also compromising Resource Guard if Multi-User Authorization 
  is used.
  - Review or manipulate policies to enable immediate deletion.
4. - Execute "Stop Protection and Delete Backup Data" commands via the Azure portal, 
CLI, PowerShell, REST API, or through automation scripts.
  - If soft delete is active, data only moves into a soft-delete state (usually 
  14 days retention) and can be restored within that time.
5. Attempt to remove items from even the soft-delete state if possible. Some attacks 
target disabling soft delete (if accessible); after the retention period, deleted 
data is permanently lost.
6. All recovery points are lost, blocking simple system and data restores and maximizing 
the attack impact. The victim organization must resort to slower, less effective, 
or non-existent recovery measures.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Impact |
| Surface | Azure, Azure::Security::Entra ID, AWS::Storage, Azure::Compute::Virtual Machines |
| Actors | WIZARD SPIDER, Sandworm, [Enterprise] BlackByte |
| ATT&CK | [`T1485`](https://attack.mitre.org/techniques/T1485) Data Destruction<br>[`T1485.001`](https://attack.mitre.org/techniques/T1485/001) Data Destruction: Lifecycle-Triggered Deletion<br>[`T1561`](https://attack.mitre.org/techniques/T1561) Disk Wipe |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries gain privileged access to an Azure environment, often through phishing, 
credential theft, or exploitation of misconfigurations, to compromise a global administrator 
or backup operator account.

**Kill chain** (phase 17 of 18, stage Action on Objectives): … Collection → Exfiltration → **Impact** → Objectives

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound<br>+8"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +3"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - Key Vault<br>persistence +3"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Azure AD Connect abuse +4"])
        kc12(["Execution<br>Changes to Azure<br>infrastructure deployed<br>through Azure CLI +1"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+5"])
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
    class kc1,kc3,kc4,kc6,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Monetary Loss<br>Lose Capabilities<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Business disruption |
| Leverage | Tampering<br>Information Disclosure<br>Denial of Service<br>Elevation of privilege<br>Modify configuration<br>Modify data | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action attempting to deny access to valid users, such as by making a web server temporarily unavailable or unusable.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| AWS::Storage | AWS storage services |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| WIZARD SPIDER | `misp::bdf4fe4f-af8a-495f-a719-cf175cecda1f` | misp | Wizard Spider is reportedly associated with Grim Spider and Lunar Spider. |
| Sandworm | `misp::f512de42-f76b-40d2-9923-59e7dbdfec35` | misp | This threat actor targets industrial control systems, using a tool called Black Energy, associated with electricity and power generation for espionage, denial of service, and data destruction purposes. |
| [[Enterprise] BlackByte](https://attack.mitre.org/groups/G1043)<br>*also Hecamede* | `att&ck::G1043` | att&ck | [BlackByte](https://attack.mitre.org/groups/G1043) is a ransomware threat actor operating since at least 2021. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1485`](https://attack.mitre.org/techniques/T1485) | Data Destruction | Impact | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt availability to systems, services, and network resources. |
| [`T1485.001`](https://attack.mitre.org/techniques/T1485/001) | Data Destruction: Lifecycle-Triggered Deletion | Impact | *No rule* | Adversaries may modify the lifecycle policies of a cloud storage bucket to destroy all objects stored within. |
| [`T1561`](https://attack.mitre.org/techniques/T1561) | Disk Wipe | Impact | *No rule* | Adversaries may wipe or corrupt raw disk data on specific systems or in large numbers in a network to interrupt availability to system and network resources. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Azure - Backup Delete
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
        thr4{{"Azure - Gather Resource<br>Data"}}
        thr5{{"Azure - Gather Victim Data"}}
        thr6{{"Azure - Key Vault<br>reconnaissance"}}
        thr7{{"Azure - Storage Blobs<br>Reconnaissance"}}
        thr8{{"Azure - Storage container<br>reconnaissance"}}
        thr30{{"Azure - Gather Application<br>Information"}}
        thr31{{"Azure - Gather Role<br>Information"}}
        thr36{{"Azure - Gather User<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr11{{"Spearphishing Link"}}
        thr12{{"Spearphishing Attachment"}}
        thr38{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr40{{"Social engineering attack<br>using Microsoft Teams"}}
    end
    subgraph lane3["Social Engineering"]
        thr39{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr16{{"Azure - Key Vault<br>persistence"}}
        thr19{{"Azure - App registration<br>persistence"}}
        thr26{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr27{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane5["Command & Control"]
        thr23{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane6["Privilege Escalation"]
        thr18{{"Azure AD Connect abuse"}}
        thr28{{"Azure app registration -<br>privilege escalation"}}
        thr29{{"Azure - Principal<br>Impersonation"}}
        thr34{{"Cloud IAM role assumption"}}
        thr37{{"Azure - Elevated Access<br>Toggle"}}
    end
    subgraph lane7["Execution"]
        thr20{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
        thr33{{"Code execution via custom<br>script extensions in Azure"}}
    end
    subgraph lane8["Credential Access"]
        thr9{{"Azure - Valid Credentials"}}
        thr10{{"Resource Secret Reveal in<br>Azure"}}
        thr13{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"MFA Bypass Techniques"}}
        thr21{{"Ghost logins attempts"}}
        thr41{{"SIM-card swapping"}}
    end
    subgraph lane9["Lateral Movement"]
        thr14{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
        thr17{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr32{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
    end
    subgraph lane10["Collection"]
        thr22{{"Azure - Hijack Entra ID<br>Applications"}}
        thr25{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    subgraph lane11["Impact"]
        thr1{{"Azure - Backup Delete"}}
        thr2{{"Azure - Soft-Delete<br>Recovery"}}
    end
    thr24{{"MS 365 admin compromised<br>account"}}
    thr35{{"Azure - Storage account<br>reconnaissance"}}
    thr2 <-.->|"synergize"| thr1
    thr2 -.->|"enabled"| thr3
    thr2 -.->|"enabled"| thr4
    thr2 -.->|"enabled"| thr5
    thr2 -.->|"enabled"| thr6
    thr2 -.->|"enabled"| thr7
    thr2 -.->|"enabled"| thr8
    thr2 ==>|"implemented"| thr9
    thr10 -.->|"enabled"| thr2
    thr11 -->|"precedes"| thr3
    thr12 -->|"precedes"| thr3
    thr13 -->|"precedes"| thr4
    thr14 -->|"precedes"| thr4
    thr15 ==>|"implemented"| thr13
    thr5 -->|"precedes"| thr12
    thr5 -->|"precedes"| thr11
    thr16 ==>|"implemented"| thr6
    thr6 -.->|"enabled"| thr9
    thr6 -.->|"enabled"| thr4
    thr9 -->|"precedes"| thr17
    thr9 -->|"precedes"| thr13
    thr9 -->|"precedes"| thr18
    thr9 -->|"precedes"| thr19
    thr9 -->|"precedes"| thr20
    thr9 -->|"precedes"| thr21
    thr9 -->|"precedes"| thr22
    thr9 -->|"precedes"| thr23
    thr9 -->|"precedes"| thr24
    thr9 -->|"precedes"| thr25
    thr9 -->|"precedes"| thr26
    thr9 -->|"precedes"| thr27
    thr18 -.->|"enabled"| thr9
    thr28 -->|"precedes"| thr19
    thr28 -.->|"enabled"| thr29
    thr28 -.->|"enabled"| thr9
    thr28 -.->|"enabled"| thr30
    thr29 -->|"precedes"| thr9
    thr29 -->|"precedes"| thr30
    thr15 ==>|"implemented"| thr21
    thr30 -.->|"enabled"| thr31
    thr30 -.->|"enabled"| thr3
    thr32 -.->|"enabled"| thr30
    thr31 -->|"precedes"| thr17
    thr31 -->|"precedes"| thr33
    thr31 -->|"precedes"| thr34
    thr33 -.->|"enabled"| thr31
    thr33 -.->|"enabled"| thr9
    thr7 -.->|"enabled"| thr35
    thr7 -.->|"enabled"| thr9
    thr7 -.->|"enabled"| thr4
    thr7 -.->|"enabled"| thr3
    thr35 -.->|"enabled"| thr7
    thr35 -.->|"enabled"| thr9
    thr35 -.->|"enabled"| thr4
    thr35 -.->|"enabled"| thr3
    thr8 -.->|"enabled"| thr35
    thr8 -.->|"enabled"| thr9
    thr8 -.->|"enabled"| thr4
    thr8 -.->|"enabled"| thr3
    thr10 ==>|"implemented"| thr4
    thr10 ==>|"implemented"| thr35
    thr10 ==>|"implemented"| thr6
    thr10 -.->|"enabled"| thr9
    thr10 <-.->|"synergize"| thr16
    thr1 -.->|"enabled"| thr4
    thr1 -.->|"enabled"| thr31
    thr1 -.->|"enabled"| thr36
    thr1 -.->|"enabled"| thr37
    thr38 -->|"precedes"| thr36
    thr39 -->|"precedes"| thr36
    thr40 -->|"precedes"| thr36
    thr12 ==>|"implemented"| thr38
    thr39 -->|"precedes"| thr11
    thr39 -->|"precedes"| thr12
    thr39 -->|"precedes"| thr41
    thr15 ==>|"implemented"| thr41
    thr36 -->|"precedes"| thr37
    thr9 -->|"precedes"| thr37
    thr37 -->|"precedes"| thr19
    thr37 -->|"precedes"| thr16
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29,thr30,thr31,thr32,thr33,thr34,thr35,thr36,thr37,thr38,thr39,thr40,thr41 threat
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
| `enabled` | [Azure - Gather Resource Data](azure-gather-resource-data.md) | support | The attacker obtains credentials (via phishing, password spray, leaked keys) granting at least Reader access to the target Azure tenant. |
| `enabled` | [Azure - Gather Role Information](azure-gather-role-information.md) | support | Adversaries need to identify privileged accounts and misconfigured role assignments that can be exploited for privilege escalation. |
| `enabled` | [Azure - Gather User Information](azure-gather-user-information.md) | support | Adversaries use publicly accessible endpoints, misconfigured applications, or phishing emails to harvest user names, email addresses, job titles, and group memberships. |
| `enabled` | [Azure - Elevated Access Toggle](azure-elevated-access-toggle.md) | support | Adversaries successfully compromise a Global Administrator account in Entra ID (Azure AD), either via phishing, credential theft, or session hijacking. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT705/AZT705/](https://microsoft.github.io/Azure-Threat-Research-Matrix/Impact/AZT705/AZT705/) |
| Public | 2 | [https://docs.azure.cn/en-us/backup/protect-backups-from-ransomware-faq](https://docs.azure.cn/en-us/backup/protect-backups-from-ransomware-faq) |
| Public | 3 | [https://n2ws.com/blog/azure-soft-delete-ransomware-defense](https://n2ws.com/blog/azure-soft-delete-ransomware-defense) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2c6058fb-21db-47fe-99bc-a07cb70c53e4` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-04` |
| Modified | `2025-09-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
