[Catalogue](../README.md) / [Threat vectors](README.md)

# Use Windows utilities to manipulate a local account or group

*Threat vector · `threat::1.1` · version 3 · modified 2025-02-10 · TLP:CLEAR*

Local account manipulation involves creating, modifying, or exploiting local 
user accounts on a computer system, typically for malicious purposes. Local 
accounts are user accounts stored and managed locally on a specific computer 
device.

### Utilities Related to Local Account Manipulation:

#### 1. net.exe
**Description**: A command-line utility used for network administration tasks, 
including managing user accounts and network shares. Threat actors can use 
it to create new user accounts and add them to privileged groups.

Example:

```bash
net user attacker P@ssw0rd! /add
net localgroup administrators attacker /add
```
This sequence creates a new user named "attacker" and adds them to the local 
administrators group, granting full system access.

#### PowerShell Cmdlets
##### New-LocalUser 
The New-LocalUser cmdlet is used to create a new local 
user account on a Windows machine.
`New-LocalUser -Name "username" -Password (ConvertTo-SecureString "P@ssw0rd!"
 -AsPlainText -Force) -Description "Description" -FullName "Full Name"`

Parameters:
-Name: Specifies the name of the new local user.
-Password: Assigns a password to the new user account. The password must be 
provided as a **secure string.**
-Description: (Optional) Adds a description for the user account.
-FullName: (Optional) Provides the full name of the user.

##### Add-LocalGroupMember
The Add-LocalGroupMember cmdlet adds a user to a local group, which can be 
used to grant the user additional privileges.
`Add-LocalGroupMember -Group "Administrators" -Member "username"`

Parameters:
-Group: Specifies the local group to which the user will be added.
-Member: Specifies the user account to add to the group.


#### Changing a Local Password
Using net.exe: The net.exe utility can be used to change a user's 
password.  

`net user username newpassword``

Using PowerShell: PowerShell can also be used to change a 
local user's password.  

```
$user = [ADSI]("WinNT://./username,user")
$user.SetPassword("NewP@ssw0rd!")

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Significant incident |
| Kill chain | Execution |
| Surface | Windows, Windows::Desktop, Active Directory, Customer Support, Code Repositories |
| Actors | WIZARD SPIDER, APT29, Lazarus Group |
| ATT&CK | [`T1546`](https://attack.mitre.org/techniques/T1546) Event Triggered Execution<br>[`T1562.001`](https://attack.mitre.org/techniques/T1562/001) Impair Defenses: Disable or Modify Tools<br>[`T1078.003`](https://attack.mitre.org/techniques/T1078/003) Valid Accounts: Local Accounts<br>[`T1136.001`](https://attack.mitre.org/techniques/T1136/001) Create Account: Local Account<br>[`T1087.001`](https://attack.mitre.org/techniques/T1087/001) Account Discovery: Local Account<br>[`T1098.007`](https://attack.mitre.org/techniques/T1098/007) Account Manipulation: Additional Local or Domain Groups |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actors must have access to a Windows system with sufficient privileges 
to execute administrative utilities.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Abuse Windows Utilities to<br>Enable Persistence"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access"])
        kc14(["Lateral Movement"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Reputational Damages<br>Business disruption<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Business disruption<br>Increased operating costs |
| Leverage | Elevation of privilege<br>Modify configuration<br>New Accounts<br>Information Disclosure<br>Infrastructure Compromise<br>Dwelling<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Ability to create new arbitrary user accounts.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Customer Support | Customer support and helpdesk platforms |
| Code Repositories | Source code hosting and version control platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| WIZARD SPIDER | `misp::bdf4fe4f-af8a-495f-a719-cf175cecda1f` | misp | Wizard Spider is reportedly associated with Grim Spider and Lunar Spider. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.003`](https://attack.mitre.org/techniques/T1078/003) | Valid Accounts: Local Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Adversaries may obtain and abuse credentials of a local account as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1098.007`](https://attack.mitre.org/techniques/T1098/007) | Account Manipulation: Additional Local or Domain Groups | Persistence, Privilege Escalation | *No rule* | An adversary may add additional local or domain groups to an adversary-controlled account to maintain persistent access to a system or domain. |
| [`T1136.001`](https://attack.mitre.org/techniques/T1136/001) | Create Account: Local Account | Persistence | *No rule* | Adversaries may create a local account to maintain access to victim systems. |
| [`T1546`](https://attack.mitre.org/techniques/T1546) | Event Triggered Execution | Persistence, Privilege Escalation | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may establish persistence and/or elevate privileges using system mechanisms that trigger execution based on specific events. |
| [`T1087.001`](https://attack.mitre.org/techniques/T1087/001) | Account Discovery: Local Account | Discovery | *No rule* | Adversaries may attempt to get a listing of local system accounts. |
| [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) | Impair Defenses: Disable or Modify Tools | Defense Evasion | *No rule* | Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Use Windows utilities to manipulate a local account or group
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Persistence"]
        thr5{{"Abuse Windows Utilities to<br>Enable Persistence"}}
    end
    subgraph lane2["Execution"]
        thr1{{"Use Windows utilities to<br>manipulate a local account<br>or group"}}
        thr2{{"Abuse of Windows Utilities"}}
        thr3{{"PowerShell usage for<br>credential manipulation"}}
        thr4{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
    end
    thr2 ==>|"implemented"| thr1
    thr1 -->|"precedes"| thr3
    thr1 -->|"precedes"| thr4
    thr1 -->|"precedes"| thr5
    thr2 ==>|"implemented"| thr5
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [Abuse of Windows Utilities](abuse-of-windows-utilities.md) | atomicity | This TVM is implementing the bigger TVM : Abuse of Windows Utilities |
| `precedes` | [PowerShell usage for credential manipulation](powershell-usage-for-credential-manipulation.md) | sequence | PowerShell cmdlets and functions can be used to list and manipulate current user account (example Get-Credential). |
| `precedes` | [Using a Windows command prompt for credential manipulation](using-a-windows-command-prompt-for-credential-manipulation.md) | sequence | A threat actor can use command prompt (CMD) utility to create, modify, delete or read a local user account. |
| `precedes` | [Abuse Windows Utilities to Enable Persistence](abuse-windows-utilities-to-enable-persistence.md) | sequence | A threat actor can abuse drop a web shell on Windows or to exploit native Windows tools and applications for malicious purposes (example: Microsoft Web Deployment tool, Windows Terminal Service, WMIC command-line tool and others). |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.manageengine.com/products/eventlog/cyber-security/account-manipulation.html](https://www.manageengine.com/products/eventlog/cyber-security/account-manipulation.html) |
| Public | 2 | [https://d3fend.mitre.org/offensive-technique/attack/T1098/](https://d3fend.mitre.org/offensive-technique/attack/T1098/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `596d294a-9aa8-41b2-9507-5c9d605de6b4` |
| Schema | `threat::1.1` |
| Version | `3` |
| Created | `2024-11-06` |
| Modified | `2025-02-10` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
