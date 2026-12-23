[Catalogue](../README.md) / [Threat vectors](README.md)

# Phishing with Azure AD B2B Collaboration

*Threat vector · `threat::1.0` · version 2 · modified 2025-10-01 · TLP:CLEAR*

Phishing with Azure AD B2B Collaboration involves exploiting the service to send 
malicious invitations that appear to come from Microsoft or other third-parties,
making it difficult for the user to detect that it is not legitimate.
Here are the key points:

### Malicious Invitations 
Adversaries can create a free trial for Azure AD Premium and set up an Enterprise App 
with single sign-on (SSO) through a user-defined URL, which can be the adversary 
own website. This app can then be assigned to new users, allowing the adversaries to 
insert phishing recipients[1].

### Email Elements
The invitation email typically includes a warning about phishing, but the email 
itself appears legitimate. It is sent from a Microsoft address and includes a link 
to a landing page that may redirect users to the adversary site. The email may 
also include the inviter name and profile image for added credibility[3].

### Authentication Flow 
When a user accepts the invitation, they are redirected to the adversary site, 
may look like a legitimate Microsoft page. This can be achieved by creating an 
outdated OneDrive logo or using a well-known brand name in the Entra ID organization[1].

### Technical Details 
The phishing campaign can be set up using PowerShell commands to manage Azure AD 
and MSOnline modules. The adversaries can also use the Create invitation API to 
customize the invitation message and ensure it appears legitimate[2][4].

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Social Engineering |
| Surface | Windows, Microsoft::Microsoft 365, Azure::Security::Entra ID, Azure, Windows::Desktop, AWS::Storage, Entra ID, Kerberos, Remote Access |
| Actors | [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1566`](https://attack.mitre.org/techniques/T1566) Phishing |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need administrative privileges or access to an existing Azure AD Premium account, or to create a new free trial account. After this, the capability to set up an Enterprise App with single sign-on through a user-defined URL, which can be their own website to deceive the user.

**Kill chain** (phase 4 of 18, stage Initial Foothold): … Weaponization → Delivery → **Social Engineering** → Exploitation → Persistence …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Attachment"])
        kc4(["Social Engineering<br>this threat"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Scheduled task<br>manipulation using Azure<br>Portal +1"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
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
    class kc4 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc4 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3,kc6 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Competitive disadvantage<br>Business disruption<br>Lose Capabilities | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Loss of competitive advantage<br>Business disruption<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Spoofing<br>Infrastructure Compromise<br>Information Disclosure<br>New Accounts | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Ability to create new arbitrary user accounts. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Social Engineering | Techniques aimed at the manipulation of people to perform unsafe actions. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Azure | Microsoft Azure cloud platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| AWS::Storage | AWS storage services |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Kerberos | Kerberos network authentication protocol |
| Remote Access | Remote access solutions (non-VPN) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1566`](https://attack.mitre.org/techniques/T1566) | Phishing | Initial Access | *No rule* | Adversaries may send phishing messages to gain access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Phishing with Azure AD B2B Collaboration
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr4{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Social Engineering"]
        thr1{{"Phishing with Azure AD B2B<br>Collaboration"}}
    end
    subgraph lane3["Persistence"]
        thr2{{"Scheduled task<br>manipulation using Azure<br>Portal"}}
        thr3{{"Scheduled tasks to<br>maintain persistence in<br>registry"}}
    end
    thr2 -->|"precedes"| thr1
    thr2 <-.->|"synergize"| thr3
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

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://securepractice.co/blog/phishing-with-azure-ad-b2b-collaboration](https://securepractice.co/blog/phishing-with-azure-ad-b2b-collaboration) |
| Public | 2 | [https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access](https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access) |
| Public | 3 | [https://learn.microsoft.com/en-us/entra/external-id/invitation-email-elements](https://learn.microsoft.com/en-us/entra/external-id/invitation-email-elements) |
| Public | 4 | [https://dirkjanm.io/assets/raw/US-22-Mollema-Backdooring-and-hijacking-Azure-AD-accounts_final.pdf](https://dirkjanm.io/assets/raw/US-22-Mollema-Backdooring-and-hijacking-Azure-AD-accounts_final.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `f9a6f927-d08c-40c1-85af-01331c471def` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-12-12` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
