[Catalogue](../README.md) / [Threat vectors](README.md)

# Social engineering attack using Microsoft Teams

*Threat vector · `threat::1.0` · version 4 · modified 2025-10-01 · TLP:CLEAR*

Adversaries are using compromised Microsoft 365 tenants to create technical
support-themed domains and send tech support lures via Microsoft Teams, 
attempting to trick users of the targeted organizations using social engineering.    

They aim to manipulate users into granting approval for multifactor authentication
(MFA) prompts, ultimately aiming to steal their credentials.    

#### Attack phases    

**Preparation phase**    

Attackers compromise an Azure tenant, rename it and add a new onmicrosoft[.]com
subdomain. It will use security-themed or product name-themed keywords to create
a new subdomain, such as teamsprotection.onmicrosoft[.]com 
Add a new user associated with that domain from which the attacker will send the
outbound message to the target tenant.    

**Social engineering phase**    

Attackers send a Teams chat message to the target from the compromised external user
masquerading as a technical support or security team; if the targeted user accepts
the message request, attackers send a Microsoft Teams message to convince the target
to enter a code into the Microsoft Authenticator app on his/her mobile device.
If the targeted user enters the code into the Authenticator app, the attacker is
granted a token to authenticate as the targeted user.    

**Post-compromise phase**    

Involves information theft from the compromised Microsoft 365 tenant, and in some 
cases, adding a device to the organisation as a managed device through Microsoft
Entra ID (formerly Azure Active Directory), likely an attempt to circumvent conditional
access policies configured to restrict access to specific resources to managed devices only.    

#### Additional Tactics: Microsoft Teams Vishing    

### Microsoft Teams Vishing    

- Attackers initiate contact via Microsoft Teams within 15-30 minutes of the email bombing.
- They pose as IT support personnel or "Help Desk Managers".
- Adversary-controlled Office 365 accounts are used, often with display names mimicking 
legitimate IT staff.
- Profile pictures and backgrounds are crafted to appear authentic.
- Attackers exploit the victim's state of confusion and urgency caused by the email bombing.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Delivery |
| Surface | Microsoft::Teams, Windows::Desktop |
| Actors | [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1199`](https://attack.mitre.org/techniques/T1199) Trusted Relationship |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attacker has compromised a valid Microsoft 365 tenant to host the lures, and valid
valid credentials in targeted M365 tenant too.
Targeted organizations must use an app like Microsoft Authenticator as second
factor (app taking the code received after successful authentication granted by 
the victim, the user, in previous step).

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather User<br>Information"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL +1"])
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
        kc13(["Credential Access<br>SIM-card swapping +1"])
        kc14(["Lateral Movement<br>Lateral movement via a<br>compromised Teams account"])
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
    class kc3 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc3 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc4,kc12,kc13,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Data Breach | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Environment dependent | Depends |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Microsoft::Teams | Microsoft Teams communication and collaboration platform |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1199`](https://attack.mitre.org/techniques/T1199) | Trusted Relationship | Initial Access | *No rule* | Adversaries may breach or otherwise leverage organizations who have access to intended victims. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Social engineering attack using Microsoft Teams
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather User<br>Information"}}
    end
    subgraph lane2["Delivery"]
        thr1{{"Social engineering attack<br>using Microsoft Teams"}}
        thr3{{"Spearphishing with an<br>attachment extension .rdp"}}
        thr8{{"Spearphishing Attachment"}}
        thr9{{"Spearphishing Link"}}
    end
    subgraph lane3["Social Engineering"]
        thr4{{"Social engineering without<br>attachment or URL"}}
        thr5{{"Impersonate IT support via<br>a spoofed phone call to<br>deceive a victim and gain<br>a remote access"}}
    end
    subgraph lane4["Execution"]
        thr7{{"Abuse of Microsoft Office<br>Applications"}}
    end
    subgraph lane5["Credential Access"]
        thr10{{"SIM-card swapping"}}
        thr11{{"MFA Bypass Techniques"}}
    end
    subgraph lane6["Lateral Movement"]
        thr6{{"Lateral movement via a<br>compromised Teams account"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr2
    thr1 ==>|"implemented"| thr5
    thr3 -->|"precedes"| thr5
    thr1 -->|"precedes"| thr6
    thr7 -.->|"enabled"| thr6
    thr8 ==>|"implemented"| thr3
    thr4 -->|"precedes"| thr9
    thr4 -->|"precedes"| thr8
    thr4 -->|"precedes"| thr10
    thr11 ==>|"implemented"| thr10
    thr8 -->|"precedes"| thr7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11 threat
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
| Public | 1 | [https://www.microsoft.com/en-us/security/blog/2023/08/02/midnight-blizzard-conducts-targeted-social-engineering-over-microsoft-teams/](https://www.microsoft.com/en-us/security/blog/2023/08/02/midnight-blizzard-conducts-targeted-social-engineering-over-microsoft-teams/) |
| Public | 2 | [https://github.com/Octoberfest7/TeamsPhisher](https://github.com/Octoberfest7/TeamsPhisher) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `06c60af1-5fa8-493c-bf9b-6b2e215819f1` |
| Schema | `threat::1.0` |
| Version | `4` |
| Created | `2023-08-07` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
