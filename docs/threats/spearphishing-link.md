[Catalogue](../README.md) / [Threat vectors](README.md)

# Spearphishing Link

*Threat vector · `threat::1.0` · version 5 · modified 2025-10-01 · TLP:CLEAR*

Adversaries may send spearphishing emails with a malicious link in an
attempt to gain access to victim systems. This sub-technique employs
the use of links to download malware, instead of attaching malicious
files to the email itself to avoid defences that may inspect email
attachments.      

All forms of spearphishing are targeted at a specific individual or
company. Generally, the links will be accompanied by social engineering
text and require the user to actively click or copy and paste an URL into
a browser, leveraging user execution. The visited website may compromise
the web browser using an exploit, or the user will be prompted to download
applications, documents, zip files, or even executables depending on the
pretext for the email in the first place. Attackers may also include links
that are intended to interact directly with an email reader, including
embedded images intended to exploit the end system directly or verify
the receipt of an email (i.e. web bugs/web beacons).  

In this type of phishing a threat actor impersonates to appear as
a user's trusted contact like their colleague or other known friends.
Threat actors can also impersonate a large companies with trustworthy
image, brand and reputation to give the emails more believability and
reach. They put deceptive links in the email to entice a victim to
click on the link ref [4, 5].        

In some of the spearphishing campaigns, a threat actor named Webworm
was using GitHub malicious repositories and links to them to spread and
infect more developers and end-users. As GitHub is one of the top million
domains with a lot of visits and clicks the attacker's goal is to hide
in plain sight.   

#### AI-themed phishing campaigns

Adversaries create spearphishing links or sites that mimic AI
applications, which appear to offer legitimate AI tools, tricking
users into downloading and executing trojanised AI-themed software.
For example, this could lead to the installation of Gipy malware,
a strain of infostealer malware that steals sensitive information
and loads additional malicious software from GitHub, including
various types of information stealers and remote access trojans.  

#### Themed-documents lure campaigns 

Several reports mention that the threat actors prepare their campaign 
by using areas of activity and visual identity of companies or public 
administrations in contact with the targets in order to craft more 
deceiving and appealing emails to lure the targets. This preparation
aims to raise the successful rate of the phishing campaigns.  

Spearphishing emails prepared to deal with topics in the areas of an 
Union entity may decive more Union entity staff to follow the link.
ref [b].  

In one campaign it was observed that after direct exchanges over emails 
and whatsapp messages, the victim received an email having a specifically 
crafted politically oriented subject with a malicious link ref [e].    

#### Spearphishing via QR Codes (Quishing)
##### Description

Spearphishing via QR codes, also known as "quishing," is an emerging
cybersecurity threat where attackers use malicious QR codes to target
specific individuals or organizations. This technique combines the
deceptive nature of phishing with the convenience of QR codes to trick
victims into revealing sensitive information or compromising their
devices.  

##### **How Quishing Works**

1. Attackers generate a QR code that leads to a falsified website or
malicious content.
2. The malicious QR code is distributed through various channels, such as
emails, social media, or even physical locations.
3. Victims are lured into scanning the QR code, often under the guise of
accessing exclusive content or necessary information.
4. Upon scanning, users are directed to phishing websites or trigger the
download of malware.  

#### Spearphishing with enbedded HTML link
##### Description

Embedded HTML links in the context of spear phishing, refer
to malicious links that are embedded within an email or message
using HTML code. These links may appear legitimate from a trusted 
source or known organization but actually they mask their true
destionation. For example, they can be encoded or obfuscated
to hide their source destination.  

Example: 

In one of the reports was observed that clicking a malicious HTML
link redirected a victim first to malicious HubSpot Free Forms and then
to credential harvesting pages mimicking Microsoft Azure and Outlook Web
App (OWA) login portals ref [d].

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Significant incident |
| Kill chain | Delivery |
| Surface | Mobile, Windows, Microsoft::Microsoft 365, Mobile::Android, Mobile::iOS, Code Repositories::GitHub, Code Repositories::GitLab, Email, Windows::Desktop |
| Actors | APT42 |
| ATT&CK | [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) Phishing: Spearphishing Link<br>[`T1036`](https://attack.mitre.org/techniques/T1036) Masquerading<br>[`T1656`](https://attack.mitre.org/techniques/T1656) Impersonation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Spear phishing requires more preparation and time to achieve success than
a phishing attack. That is because spear-phishing attackers attempt to
obtain vast amounts of personal information about their victims,  
the entities their work for, or their areas of interest.  

Attackers can get the personal information they need using different ways:
to compromise an email or messaging system trough other means, to use OSINT,
scouring Social Media or glean personal information from the user's online
presence.

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Victim Data<br>+1"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
        kc4(["Social Engineering<br>Social engineering without<br>attachment or URL"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Google Calendar service as<br>C2"])
        kc7(["Defense Evasion<br>Android attack using app<br>running on emulator +2"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access<br>Consent phishing attack +5"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
        kc16(["Exfiltration"])
        kc17(["Impact"])
        kc18(["Objectives<br>Mobile malware attacks<br>targeting iOS"])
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
    class kc1,kc4,kc6,kc7,kc13,kc18 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Reputational Damages<br>Data Breach<br>Identity Theft<br>Business disruption<br>Impairement<br>Operating costs | Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Increased operating costs |
| Leverage | Spoofing<br>Software installation<br>Elevation of privilege<br>Information Disclosure<br>Tampering<br>Infrastructure Compromise | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Software installation or code modification<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Windows | Microsoft Windows operating systems (all versions) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Code Repositories::GitHub | GitHub source code hosting and collaboration |
| Code Repositories::GitLab | GitLab DevOps lifecycle tool |
| Email | Email infrastructure and services |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| APT42 | `misp::35f887ad-6709-4d0b-8e9c-6b3fa09c783f` | misp | Iranian state-sponsored cyber espionage group tasked with conducting information collection and surveillance operations against individuals and organizations of strategic interest to the Iranian government. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) | Phishing: Spearphishing Link | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. |
| [`T1036`](https://attack.mitre.org/techniques/T1036) | Masquerading | Stealth | *No rule* | Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. |
| [`T1656`](https://attack.mitre.org/techniques/T1656) | Impersonation | Defense Evasion | *No rule* | Adversaries may impersonate a trusted person or organization in order to persuade and trick a target into performing some action on their behalf. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Spearphishing Link
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Victim Data"}}
        thr6{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr1{{"Spearphishing Link"}}
        thr3{{"Spearphishing Attachment"}}
        thr7{{"GodFather Banking Trojan"}}
        thr9{{"Mobile device compromised<br>by spyware app"}}
    end
    subgraph lane3["Social Engineering"]
        thr16{{"Social engineering without<br>attachment or URL"}}
    end
    subgraph lane4["Persistence"]
        thr10{{"Google Calendar service as<br>C2"}}
    end
    subgraph lane5["Defense Evasion"]
        thr8{{"Android attack using app<br>running on emulator"}}
        thr11{{"HTML smuggling technique"}}
        thr12{{"LNK files downloaded on a<br>workstation"}}
    end
    subgraph lane6["Credential Access"]
        thr4{{"Consent phishing attack"}}
        thr5{{"Pass-the-cookie Attack"}}
        thr13{{"MFA fatigue"}}
        thr14{{"MFA Bypass Techniques"}}
        thr17{{"SIM-card swapping"}}
        thr19{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
    end
    subgraph lane7["Objectives"]
        thr15{{"Mobile malware attacks<br>targeting iOS"}}
    end
    thr18{{"Typosquatting domain<br>attack for disinformation"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr1 -->|"precedes"| thr4
    thr5 ==>|"implemented"| thr4
    thr1 -->|"precedes"| thr6
    thr3 -->|"precedes"| thr6
    thr1 -->|"precedes"| thr7
    thr3 -->|"precedes"| thr7
    thr7 <-.->|"synergize"| thr8
    thr7 -.->|"enabled"| thr9
    thr1 -->|"precedes"| thr10
    thr1 -->|"precedes"| thr11
    thr3 -->|"precedes"| thr11
    thr1 -->|"precedes"| thr12
    thr1 -->|"precedes"| thr13
    thr3 -->|"precedes"| thr13
    thr14 ==>|"implemented"| thr13
    thr15 -->|"precedes"| thr1
    thr15 -->|"precedes"| thr3
    thr15 -->|"precedes"| thr9
    thr16 -->|"precedes"| thr1
    thr16 -->|"precedes"| thr3
    thr16 -->|"precedes"| thr17
    thr18 -->|"precedes"| thr1
    thr19 -->|"precedes"| thr5
    thr14 ==>|"implemented"| thr5
    thr14 ==>|"implemented"| thr19
    thr14 ==>|"implemented"| thr17
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.greathorn.com/blog/what-are-the-3-phases-of-the-phishing-attack-kill-chain/](https://www.greathorn.com/blog/what-are-the-3-phases-of-the-phishing-attack-kill-chain/) |
| Public | 2 | [https://www.zerofox.com/blog/anatomy-of-a-phishing-attack/](https://www.zerofox.com/blog/anatomy-of-a-phishing-attack/) |
| Public | 3 | [https://www.csoonline.com/article/3334617/what-is-spear-phishing-examples-tactics-and-techniques.html](https://www.csoonline.com/article/3334617/what-is-spear-phishing-examples-tactics-and-techniques.html) |
| Public | 4 | [https://www.aura.com/learn/phishing-email-examples](https://www.aura.com/learn/phishing-email-examples) |
| Public | 5 | [https://www.accessnow.org/russian-phishing-campaigns/](https://www.accessnow.org/russian-phishing-campaigns/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `1a68b5eb-0112-424d-a21f-88dda0b6b8df` |
| Schema | `threat::1.0` |
| Version | `5` |
| Created | `2022-03-14` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
