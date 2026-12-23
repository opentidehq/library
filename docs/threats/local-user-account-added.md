[Catalogue](../README.md) / [Threat vectors](README.md)

# Local user account added

*Threat vector · `threat::1.0` · version 1 · modified 2024-12-13 · TLP:CLEAR*

Threat actors may add or modify local user accounts on compromised systems to 
establish persistence, maintain unauthorized access, and potentially 
escalate privileges. By leveraging administrative permissions—often obtained 
through credential theft, exploitation of vulnerabilities, or lateral movement—
adversaries create new user accounts that allow them to re-enter the system 
at will, even if initial malware implants or other backdoor mechanisms 
are detected and removed.  

## Windows

Adversaries might run commands like :
```bash
net user /add [username] [password] 
or 
net localgroup administrators [username] /add
```

To stealthily provision accounts with elevated permissions. 

## Linux or macOS

Threat actors may modify :
```bash
/etc/passwd
or 
/etc/shadow
``` 
or use commands like `useradd` or `dscl` to create new users.
The changes perfomed by using the above commands can be detected by 
monitoring certain paths, such as `/usr/sbin/useradd`.  
In some cases, attackers may script these actions to occur automatically during 
their post-exploitation phase, making detection more challenging.  

In practice, once these local accounts are established, the attackers can 
maintain a foothold within the environment, pivot to other hosts, 
exfiltrate data, or stage further attacks. The long-term impact of such 
account additions may lead to data breaches, reputation damage, financial 
loss and regulatory consequences.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Persistence |
| Surface | Windows, Linux, macOS, Windows::Desktop, Web Servers, Database Management, Azure::Compute::Virtual Machines |
| ATT&CK | [`T1136.001`](https://attack.mitre.org/techniques/T1136/001) Create Account: Local Account |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have existing administrative privileges on a compromised host 
within the targeted infrastructure to create or modify local user accounts.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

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
        kc5(["Exploitation<br>Unauthorized account<br>provisioning via exposed<br>registration flow +1"])
        kc6(["Persistence<br>this threat"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access<br>Pass-the-cookie Attack +2"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Late access control<br>enforcement via redirect<br>body leakage"])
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
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc5,kc10,kc13,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach<br>Reputational Damages<br>Identity Theft<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption |
| Leverage | Elevation of privilege<br>New Accounts<br>Modify configuration | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Ability to create new arbitrary user accounts.<br>Modify configuration or services |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Database Management | Database management systems |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1136.001`](https://attack.mitre.org/techniques/T1136/001) | Create Account: Local Account | Persistence | *No rule* | Adversaries may create a local account to maintain access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Local user account added
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr4{{"User information gathering<br>in Linux systems"}}
    end
    subgraph lane2["Exploitation"]
        thr2{{"Unauthorized account<br>provisioning via exposed<br>registration flow"}}
        thr3{{"Client-controlled session<br>state authentication<br>bypass"}}
    end
    subgraph lane3["Persistence"]
        thr1{{"Local user account added"}}
    end
    subgraph lane4["Discovery"]
        thr5{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    subgraph lane5["Credential Access"]
        thr6{{"Pass-the-cookie Attack"}}
        thr8{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr9{{"MFA Bypass Techniques"}}
    end
    subgraph lane6["Collection"]
        thr7{{"Late access control<br>enforcement via redirect<br>body leakage"}}
    end
    thr2 <-.->|"synergize"| thr1
    thr3 -.->|"enabled"| thr2
    thr1 -->|"precedes"| thr4
    thr5 -->|"precedes"| thr4
    thr3 <-.->|"synergize"| thr6
    thr3 <-.->|"synergize"| thr7
    thr8 -->|"precedes"| thr6
    thr9 ==>|"implemented"| thr6
    thr9 ==>|"implemented"| thr8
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

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/aae66dc0-74b4-4807-b480-b35f8027abb4/](https://research.splunk.com/endpoint/aae66dc0-74b4-4807-b480-b35f8027abb4/) |
| Public | 2 | [https://research.splunk.com/endpoint/f8c325ea-506e-4105-8ccf-da1492e90115/](https://research.splunk.com/endpoint/f8c325ea-506e-4105-8ccf-da1492e90115/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `e2d8ce6b-f21e-4444-a828-0c6b722a9c93` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-12-12` |
| Modified | `2024-12-13` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
