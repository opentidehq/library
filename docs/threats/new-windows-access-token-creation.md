[Catalogue](../README.md) / [Threat vectors](README.md)

# New Windows access token creation

*Threat vector · `threat::1.0` · version 1 · modified 2025-02-27 · TLP:CLEAR*

A Windows access token is a data structure that contains information
about a user's security context, including their security identifier
(SID), group membership, privileges, and other security-related
information. When a user logs in, the system generates an access
token for them. A threat actor may create such access token on
behalf of the Windows user and to use it to access system resources
or to escalate privileges for further access or lateral movement
ref [1].    

### Windows access token creation steps

The access token creation process in Windows involves
the following steps:

- The Local Security Authority (LSA) validates the user's
credentials (e.g., username and password).
- The LSA creates a security database entry (SDBE) for the user.
- The LSA generates an access token for the user based on the SDBE
and the user's security context.
- The LSA attaches the access token to the user's logon session.

### Abuse of Windows API functions to create an access token

A threat actor can use the native Windows API functions to manipulate
the access token, such as `DuplicateToken`, `CreateProcessAsUser`,
`CreateRestrictedToken` and `SetThreadToken`. 

`CreateRestrictedToken` API  creates a version of an existing token
with reduced privileges by stripping out certain rights.

By manipulating these functions, the attacker can create a new token
with elevated privileges or mimic another user's token ref [3].    

### Usage of runas commands

Threat actors can use a set of runas commands to generate a new user's
access tokens and to use it on behalf on a legitimate user ref [a, 3].  

Example:

`runas /user:domain\administrator cmd`

The adversaries commonly use user's token to elevate their security
context from the administrator level to the SYSTEM level. An adversary
can use a token to authenticate to a remote system as the account for
that token if the  account has appropriate permissions on the remote
system. 

### Known toolset used by the threat actors

- Mimikatz
- Windows API (WinAPI)
- PowerShell
- Windows Token Manager (WNTM)
- Cobalt Strike
- Metasploit
- Windows Internal Database (WID)
- Token Universe tool, ref [4]

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Defense Evasion |
| Surface | Windows, OAuth / OIDC, Windows::Desktop, Application Layer::HTTP, Customer Support |
| Actors | FIN6, [Enterprise] FIN6, Gelsemium, FIN13, [Enterprise] FIN13 |
| ATT&CK | [`T1134.003`](https://attack.mitre.org/techniques/T1134/003) Access Token Manipulation: Make and Impersonate Token |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor exploits native Windows features as Windows API calls or
Windows native commands to generate in the system a new user access token.

**Kill chain** (phase 7 of 18, stage Initial Foothold): … Exploitation → Persistence → **Defense Evasion** → Command & Control → Pivoting …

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
        kc7(["Defense Evasion<br>this threat"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Duplicate an access token<br>in a new process to<br>elevate privileges +1"])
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
    class kc7 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc7 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc11 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Impairement<br>Nuisance<br>Lose Capabilities<br>Operating costs | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Increased operating costs |
| Leverage | Elevation of privilege<br>Infrastructure Compromise<br>Modify privileges<br>Dwelling | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Modify privileges or permissions<br>Active or passive extended presence in the target, which performs adversarial operations continuously. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Windows::Desktop | Microsoft Windows desktop editions |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Customer Support | Customer support and helpdesk platforms |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| Gelsemium | `misp::2dd31182-bae1-48ed-8bb3-805a3df89783` | misp | The Gelsemium group has been active since at least 2014 and was described in the past by a few security companies. |
| FIN13 | `misp::60fa684d-c738-4b77-98fb-3f6605e2bb82` | misp | Since 2017, Mandiant has been tracking FIN13, an industrious and versatile financially motivated threat actor conducting long-term intrusions in Mexico with an activity timeframe stretching back as early as 2016. |
| [[Enterprise] FIN13](https://attack.mitre.org/groups/G1016)<br>*also Elephant Beetle* | `att&ck::G1016` | att&ck | [FIN13](https://attack.mitre.org/groups/G1016) is a financially motivated cyber threat group that has targeted the financial, retail, and hospitality industries in Mexico and Latin America, as early as 2016. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1134.003`](https://attack.mitre.org/techniques/T1134/003) | Access Token Manipulation: Make and Impersonate Token | Privilege Escalation, Stealth | *No rule* | Adversaries may make new tokens and impersonate users to escalate privileges and bypass access controls. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of New Windows access token creation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr1{{"New Windows access token<br>creation"}}
    end
    subgraph lane2["Privilege Escalation"]
        thr2{{"Duplicate an access token<br>in a new process to<br>elevate privileges"}}
        thr3{{"Access token manipulation"}}
    end
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Duplicate an access token in a new process to elevate privileges](duplicate-an-access-token-in-a-new-process-to-elevate-privileges.md) | sequence | A creation of a new access token can be related to a further duplication of a process in the system. |
| `succeeds` | [Access token manipulation](access-token-manipulation.md) | sequence | A threat actor may create a new token and use further token manipulation technique to create process and activities on behalf of an existing legitimate user in the environment. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://ignaciojhd.github.io/articles/AccessTokens/](https://ignaciojhd.github.io/articles/AccessTokens/) |
| Public | 2 | [https://learn.microsoft.com/en-us/security/operations/token-theft-playbook](https://learn.microsoft.com/en-us/security/operations/token-theft-playbook) |
| Public | 3 | [https://www.socinvestigation.com/account-manipulation-and-access-token-theft-attacks/](https://www.socinvestigation.com/account-manipulation-and-access-token-theft-attacks/) |
| Public | 4 | [https://github.com/diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `1962f0c7-2f2f-4b4c-bab0-733af8033595` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-02-19` |
| Modified | `2025-02-27` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
