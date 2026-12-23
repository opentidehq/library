[Catalogue](../README.md) / [Threat vectors](README.md)

# Duplicate an access token in a new process to elevate privileges

*Threat vector · `threat::1.0` · version 4 · modified 2025-10-01 · TLP:CLEAR*

An adversary can use automated solutions like CobaltStrike framework
to create a new process with a duplicated token to escalate privileges 
and bypass access controls. An adversary can duplicate a desired access 
token with DuplicateToken(Ex) and use it with CreateProcessWithTokenW 
to create a new process running under the security context of the 
impersonated user. This is useful for creating a new process under 
the security context of a different user.

The new process runs in the security context of the specified token. 
It can optionally load the user profile for the specified user.
Usually the function CreateProcessWithTokenW is running like 
a process winbase.h 

The process that calls CreateProcessWithTokenW must have 
SE_IMPERSONATE_NAME privilege. 

Adversaries commonly use token stealing to elevate their security context 
from the administrator level to the SYSTEM level. An adversary can use a 
token to authenticate to a remote system as the account for that token if the 
account has appropriate permissions on the remote system.

Example for spawn of a process with token duplication:
The process spawn is usually with PID (Process Identifier): 2572

spawn windows/beacon_https/reverse_https (&lt;ip_address>:443) 
in a high integrity process (token duplication)

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Privilege Escalation |
| Surface | Windows, OAuth / OIDC, Remote Access, Windows::Desktop |
| ATT&CK | [`T1134.002`](https://attack.mitre.org/techniques/T1134/002) Access Token Manipulation: Create Process with Token |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actors are using already compromised Windows environment to create 
a new process with a duplicated token. Their purpose is often to elevate 
their privileges to SYSTEM level access (NT AUTHORITY\SYSTEM), but the same 
threat vector can also be used for defense evasion and other purposes by 
duplicating other access token types and privilege levels.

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
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Elevation of privilege | Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1134.002`](https://attack.mitre.org/techniques/T1134/002) | Access Token Manipulation: Create Process with Token | Privilege Escalation, Stealth | *No rule* | Adversaries may create a new process with an existing token to escalate privileges and bypass access controls. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Duplicate an access token in a new process to elevate privileges
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr2{{"New Windows access token<br>creation"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr1{{"Duplicate an access token<br>in a new process to<br>elevate privileges"}}
        thr3{{"Access token manipulation"}}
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
| Public | 1 | [https://attack.mitre.org/techniques/T1134/](https://attack.mitre.org/techniques/T1134/) |
| Public | 2 | [https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw) |
| Public | 3 | [https://dmcxblue.gitbook.io/red-team-notes-2-0/red-team-techniques/defense-evasion/untitled-1/create-process-with-token](https://dmcxblue.gitbook.io/red-team-notes-2-0/red-team-techniques/defense-evasion/untitled-1/create-process-with-token) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `349348ca-66f5-41d2-8610-6bb61556d773` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2022-11-18` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
