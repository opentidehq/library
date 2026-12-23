[Catalogue](../README.md) / [Threat vectors](README.md)

# User information gathering in Linux systems

*Threat vector · `threat::1.0` · version 1 · modified 2025-08-12 · TLP:CLEAR*

Threat actors use various methods and tools to collect user data on Linux
systems. Some of them are given below.

### Common methods used for gathering of user's information on Linux

Examples:

- Current user: for reconnaissance purposes on a Linux system threat actors
  are using commands like `whoami` to retrieve the current username running
  on the system. Threat actors can use and `lslogins` to list an information
  about known users in the system, which typically includes details such as
  the username, UID (User ID), GID (Group ID), home directory, shell, last
  login time, and more, depending on the options used and the system
  configuration ref [1].  
- User list: a threat actor group can use a `getent` command with an option
  `passwd` or `cat /etc/passwd` command to retrieve a list of all users on
  the system ref [1].
- User ID and group ID: the `id` command can be used to retrieve the user ID
  and a group ID of the current user ref [2].
- Group list: a command `groups` &lt;group_name> can be used in Linux to view
  user's group membership. Or with other command `getent group` or cat
  `/etc/group` thereat actors can retrieve a list of all groups on the
  system ref [1],[4].  
- Other user's information: commands like `who` can show an information for
  the current logged-in user. A threat actor may use and `users` command
  to display the list of currently logged-in users on the Linux system
  ref [1].
- Linux user's activity: `w` coomand executed on Linux shows the current
  logged users activity on the system ref [1]. 
- User shell: a threat actor may run the command `getent passwd <username>`
  to retrieve the user's shell. The command output lists the user details
  from the 'passwd' database, including the username, user ID, group ID,
  home directory, and default shell ref [5].  
- Last login: an adversary can use the `lastlog` command to retrieve
  information about the last user's login ref [6]. 
- Failed login attempts: with the `faillog` command a threat actor may
  retrieve information about failed login attempts ref [7].

### Some of the known tools used for Linux user's information collection

- `Metasploit`: A penetration testing framework that includes tools for
  collecting user data and exploiting vulnerabilities.
- `Linux.Ekoms`: This is a custom tool that can collect user data, including
  login credentials and credit card numbers.
- `Linux.Mumblehard`: it's a malware that collects user data and uses it for
  spamming and phishing campaigns.
- `TsarSapphire`: This utility can collect user data, including login
  credentials and sensitive information.
- `Remaiten`: A payload for Linux which collects user data and uses it for
  malicious activities.
- `Kaiten`: A Linux malware that collects user data and potentially can use
  it further for distributed denial-of-service (DDoS) attacks.
- `Linux.Keylogger`: A keylogger that collects user keystrokes, including
  login credentials and sensitive information.
- `Mayhem`: This is a malware that can collect user data on Linux, including
  login credentials and sensitive information, and uses it for malicious
  activities.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Reconnaissance |
| Surface | Linux, Windows::Desktop, Customer Support |
| ATT&CK | [`T1589`](https://attack.mitre.org/techniques/T1589) Gather Victim Identity Information |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires an initial access to a Linux system with sufficient
rights to execute commands.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Local user account added"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"])
        kc11(["Privilege Escalation"])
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
    class kc1 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc1 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6,kc10 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach | Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Customer Support | Customer support and helpdesk platforms |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1589`](https://attack.mitre.org/techniques/T1589) | Gather Victim Identity Information | Reconnaissance | *No rule* | Adversaries may gather information about the victim's identity that can be used during targeting. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of User information gathering in Linux systems
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr1{{"User information gathering<br>in Linux systems"}}
    end
    subgraph lane2["Persistence"]
        thr3{{"Local user account added"}}
    end
    subgraph lane3["Discovery"]
        thr2{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Abusing Lolbins to Enumerate Local and Domain Accounts and Groups](abusing-lolbins-to-enumerate-local-and-domain-accounts-and-groups.md) | sequence | The threat actors may attempt to enumerate the environment using some Lolbins on a local system, domain accounts or groups to gather information for the users in the enviornoment. |
| `succeeds` | [Local user account added](local-user-account-added.md) | sequence | An adversary can use post-exploittaion techniques. For example, when a set of usernames is collected initally, after that the threat actor can use these names and data for further steps like add a local account to the system for persistence. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.tecmint.com/check-user-in-linux](https://www.tecmint.com/check-user-in-linux) |
| Public | 2 | [https://docs.rtlcopymemory.com/privilege-escalation/linux-privilege-escalation/information-gathering](https://docs.rtlcopymemory.com/privilege-escalation/linux-privilege-escalation/information-gathering) |
| Public | 3 | [https://medium.com/@velmuruganofficial/top-15-advanced-and-best-information-gathering-tools-67f07550e502](https://medium.com/@velmuruganofficial/top-15-advanced-and-best-information-gathering-tools-67f07550e502) |
| Public | 4 | [https://linuxsimply.com/getent-command-in-linux/](https://linuxsimply.com/getent-command-in-linux/) |
| Public | 5 | [https://www.geeksforgeeks.org/linux-unix/getent-command-in-linux-with-examples](https://www.geeksforgeeks.org/linux-unix/getent-command-in-linux-with-examples) |
| Public | 6 | [https://www.man7.org/linux/man-pages/man8/lastlog.8.html](https://www.man7.org/linux/man-pages/man8/lastlog.8.html) |
| Public | 7 | [https://www.cyberciti.biz/faq/faillog-in-linux-command](https://www.cyberciti.biz/faq/faillog-in-linux-command) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `8bc82ff8-e106-4377-98f1-2cb912631ffa` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-08-07` |
| Modified | `2025-08-12` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
