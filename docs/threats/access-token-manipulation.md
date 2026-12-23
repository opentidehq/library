[Catalogue](../README.md) / [Threat vectors](README.md)

# Access token manipulation

*Threat vector · `threat::1.0` · version 1 · modified 2025-02-03 · TLP:CLEAR*

### Access token:

An access token is part of the logon session of the user, and it also contains their credentials for
Windows single sign on (SSO) authentication to access local or remote network services.

When a user signs on to a machine ((irrespective of the logon type), the system generates an 
access token for them. With this access token, Windows handles the user identification,
security, and access rights on the system.

### Access token manipulation:

An attacker can manipulate access tokens to make a process appear to be initiated by a different
user account, when in reality, the request was originated by the account of the attacker.

Attackers use access tokens to escalate privileges from administrative to SYSTEM level,
allowing them to undertake malicious operations and remotely access systems in the corporate network.

### Manipulating access token by injecting malware:

- If the current logged-on user on the compromised or infected machine is a member of the administrator
  group of users or is running a process with higher privileges (e.g., by using the “runas” command),
  malware can take advantage of the privileges of the process’s access token to elevate its privileges
  on the system, allowing it to perform privileged tasks.

- Malware can enumerate the Windows processes running with higher privileges (typically SYSTEM level privileges),
  obtain the access tokens for those processes, and utilise the acquired token to launch new processes.
  As a result, the new process is launched in the context of the SYSTEM user, as represented by the token.

- Malware can also perform a token impersonation attack, in which it copies the access tokens of higher-level
  SYSTEM processes, converts them into impersonation tokens using appropriate Windows functionality, 
  and then impersonates the SYSTEM user on the infected machine, thereby elevating its privileges.

### Methods used to manipulate access tokens:  

- Theft of access tokens.
  An attacker can copy and use existing tokens from other processes to undertake malicious activities using 
  the built-in Windows API functions:
    - To make duplicate tokens of existing access tokens, utilise the DuplicateTokenEx() function.
    - The ImpersonateLoggedOnUser() function is used to run the process as another user.
    - Attackers can assign an impersonated token to a thread using the SetThreatToken() function.

- Using a stolen access token to create a new process.
  Use the CreateProcessWithTokenW() function to create a new process with a duplicated token. The attackers
  can use this function to generate tokens that implement the security context of any user they want to impersonate.

- Creating Logon sessions.
  If an attacker has the credentials for any user account, they can use the LogonUser() function to create logon 
  sessions for them remotely. They can then gain a token from the security context of the logged in user, 
  which they can give to a thread to launch a process.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Active Directory, Windows, Windows::Desktop |
| Actors | [Enterprise] HAFNIUM, [Enterprise] Lazarus Group |
| ATT&CK | [`T1098`](https://attack.mitre.org/techniques/T1098) Account Manipulation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have administrative privileges on Windows systems within 
 the enterprise network.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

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
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>New Windows access token<br>creation"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>this threat"])
        kc12(["Execution"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc7 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Business disruption<br>Reputational Damages<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Increased operating costs |
| Leverage | Modify configuration<br>Modify data<br>Tampering<br>New Accounts | Modify configuration or services<br>Modify stored data or content<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Ability to create new arbitrary user accounts. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] HAFNIUM](https://attack.mitre.org/groups/G0125)<br>*also Operation Exchange Marauder, Silk Typhoon* | `att&ck::G0125` | att&ck | [HAFNIUM](https://attack.mitre.org/groups/G0125) is a likely state-sponsored cyber espionage group operating out of China that has been active since at least January 2021. |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098`](https://attack.mitre.org/techniques/T1098) | Account Manipulation | Persistence, Privilege Escalation | *No rule* | Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Access token manipulation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr2{{"New Windows access token<br>creation"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr1{{"Access token manipulation"}}
        thr3{{"Duplicate an access token<br>in a new process to<br>elevate privileges"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 -->|"precedes"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-059a](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-059a) |
| Public | 2 | [https://www.manageengine.com/log-management/cyber-security/account-manipulation-attack.html](https://www.manageengine.com/log-management/cyber-security/account-manipulation-attack.html) |
| Public | 3 | [https://www.elastic.co/blog/how-attackers-abuse-access-token-manipulation](https://www.elastic.co/blog/how-attackers-abuse-access-token-manipulation) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2404055a-10f8-4c50-9e9b-0f26756e7838` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-02-03` |
| Modified | `2025-02-03` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
