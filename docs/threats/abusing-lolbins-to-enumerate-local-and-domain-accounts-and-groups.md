[Catalogue](../README.md) / [Threat vectors](README.md)

# Abusing Lolbins to Enumerate Local and Domain Accounts and Groups

*Threat vector · `threat::1.0` · version 5 · modified 2025-10-01 · TLP:CLEAR*

Adversaries may attempt to enumerate the environment and list all
local system and domain accounts or groups.  
To achieve this purpose, they can use variety of tools and techniques.  
Their goal is reconnaissance, gathering of user's account information on 
the system or in the domain and further usage of accounts with higher 
privilege access.


### For Windows OS:

On Windows platforms threat actors can use the net utility or dsquery,
as examples as lolbins. Net utility commands, as examples, are executed
with additional parameters like "net localgroup", "net user" for
administrators and guest accounts. For domain users and groups net
utility commands are used with the parameter /domain.  

Examples:   

- net user /domain
- net group /domain
- net localgroup on localhost
- net user on localhost
- net localgroup "Administrators" on localhost

Executable files net.exe or net1.exe are indicators for accounts enumeration.
"Net1.exe" resides in "C:\Windows\System32" like "net.exe" and indicates process 
known as Net Command or Application Installer. These .exe files are usually related 
to run applications, batch files, and scripts that call Net utility.  

Threat actors may enumerate currently or previously connected users, or a subset
of users as for example administrative users.  

### For Linux OS (including Windows Subsystem for Linux):

Here some example of commands typically used for discovery on accounts 
and groups.

- whoami        #current user (often used in legitimate scripts)
- hostname      #show or set the system's host name
- id            #print real and effective user and group IDs
- uname         #print system information
- arp
- users
- netdiscover
- ifconfig	  #configure a network interface
- nmap
- ps            #report a snapshot of the current processes
- netstat
- uname
- issue
- groups
- tcpdump
- sudo -l
- cat /etc/shadow
- cat /etc/passwd # other command could be used to list the content of the file ex: 'less', 'more' etc.
- cat /etc/group  # Groups
- cat /etc/sudoers # File that allocate system rights to users
- last            # most recent login sessions
- ldapsearch      # Get information from LDAP server
- rpcclient       # Command-line utility used to interact with Microsoft RPC protocol. Could be used to enumerate AD
- finger          #  user information lookup command

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Discovery |
| Surface | AWS::Compute::EC2, AWS::Compute::ECS, AWS::Compute::EKS, Linux, macOS, Windows, Windows::Desktop, Active Directory, Firewalls, Web Servers |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] APT1, APT1, [Enterprise] Chimera, [Enterprise] APT32, APT32, [Enterprise] Ke3chang, APT15 |
| ATT&CK | [`T1087.001`](https://attack.mitre.org/techniques/T1087/001) Account Discovery: Local Account<br>[`T1087.002`](https://attack.mitre.org/techniques/T1087/002) Account Discovery: Domain Account<br>[`T1069.001`](https://attack.mitre.org/techniques/T1069/001) Permission Groups Discovery: Local Groups<br>[`T1069.002`](https://attack.mitre.org/techniques/T1069/002) Permission Groups Discovery: Domain Groups |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries can take advantage of already compromised system (Windows or 
Linux OS or OSX) to run commands.

**Kill chain** (phase 10 of 18, stage Network Propagation): … Command & Control → Pivoting → **Discovery** → Privilege Escalation → Execution …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>User information gathering<br>in Linux systems"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Local user account added"])
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>this threat"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>Abuse of Windows Utilities"])
        kc13(["Credential Access<br>Lateral movement using<br>Impacket framework +2"])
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
    class kc10 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc10 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc6,kc7,kc12,kc13 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Nuisance<br>Reputational Damages | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Discovery | Techniques that allow an attacker to gain knowledge about a system and its network environment. |

## Surface

| Surface | Description |
| --- | --- |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| AWS::Compute::ECS | Amazon Elastic Container Service |
| AWS::Compute::EKS | Amazon Elastic Kubernetes Service |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Firewalls | Network firewall appliances and software |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] APT1](https://attack.mitre.org/groups/G0006)<br>*also Comment Crew, Comment Group, Comment Panda* | `att&ck::G0006` | att&ck | [APT1](https://attack.mitre.org/groups/G0006) is a Chinese threat group that has been attributed to the 2nd Bureau of the People’s Liberation Army (PLA) General Staff Department’s (GSD) 3rd Department, commonly known by its Military Unit… |
| APT1 | `misp::1cb7e1cc-d695-42b1-92f4-fd0112a3c9be` | misp | PLA Unit 61398 (Chinese: 61398部队, Pinyin: 61398 bùduì) is the Military Unit Cover Designator (MUCD)[1] of a People's Liberation Army advanced persistent threat unit that has been alleged to be a source of Chinese computer hacking attacks |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] Ke3chang](https://attack.mitre.org/groups/G0004)<br>*also APT15, Mirage, Vixen Panda, GREF and 4 more* | `att&ck::G0004` | att&ck | [Ke3chang](https://attack.mitre.org/groups/G0004) is a threat group attributed to actors operating out of China. |
| APT15 | `misp::3501fbf2-098f-47e7-be6a-6b0ff5742ce8` | misp | This threat actor uses phishing techniques to compromise the networks of foreign ministries of European countries for espionage purposes. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1069.001`](https://attack.mitre.org/techniques/T1069/001) | Permission Groups Discovery: Local Groups | Discovery | *No rule* | Adversaries may attempt to find local system groups and permission settings. |
| [`T1069.002`](https://attack.mitre.org/techniques/T1069/002) | Permission Groups Discovery: Domain Groups | Discovery | *No rule* | Adversaries may attempt to find domain-level groups and permission settings. |
| [`T1087.001`](https://attack.mitre.org/techniques/T1087/001) | Account Discovery: Local Account | Discovery | *No rule* | Adversaries may attempt to get a listing of local system accounts. |
| [`T1087.002`](https://attack.mitre.org/techniques/T1087/002) | Account Discovery: Domain Account | Discovery | *No rule* | Adversaries may attempt to get a listing of domain accounts. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Abusing Lolbins to Enumerate Local and Domain Accounts and Groups
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr3{{"User information gathering<br>in Linux systems"}}
    end
    subgraph lane2["Persistence"]
        thr4{{"Local user account added"}}
    end
    subgraph lane3["Defense Evasion"]
        thr7{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane4["Discovery"]
        thr1{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
        thr9{{"Windows User and Group<br>Enumeration with specific<br>tools"}}
    end
    subgraph lane5["Execution"]
        thr8{{"Abuse of Windows Utilities"}}
    end
    subgraph lane6["Credential Access"]
        thr2{{"Lateral movement using<br>Impacket framework"}}
        thr5{{"Windows credential access<br>attempt"}}
        thr6{{"Password hash cracking on<br>Windows"}}
    end
    thr1 -->|"precedes"| thr2
    thr1 -->|"precedes"| thr3
    thr4 -->|"precedes"| thr3
    thr5 -->|"precedes"| thr1
    thr5 -->|"precedes"| thr6
    thr5 -->|"precedes"| thr7
    thr5 -->|"precedes"| thr8
    thr9 <-.->|"synergize"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://attack.mitre.org/techniques/T1087/001/](https://attack.mitre.org/techniques/T1087/001/) |
| Public | 2 | [https://attack.mitre.org/software/S0039/](https://attack.mitre.org/software/S0039/) |
| Public | 3 | [https://www.nextofwindows.com/the-net-command-line-to-list-local-users-and-groups](https://www.nextofwindows.com/the-net-command-line-to-list-local-users-and-groups) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `3b1026c6-7d04-4b91-ba6f-abc68e993616` |
| Schema | `threat::1.0` |
| Version | `5` |
| Created | `2022-11-10` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
