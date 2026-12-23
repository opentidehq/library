[Catalogue](../README.md) / [Threat vectors](README.md)

# Mobile device compromised by spyware app

*Threat vector · `threat::1.0` · version 2 · modified 2025-10-01 · TLP:CLEAR*

Earlier versions of spyware apps were installed on smartphones through vulnerabilities
in commonly used apps, or involving an SMS or iMessage that provides a link to a website. 
If clicked, this link delivers malicious software that compromises the device.
It can also be installed over a wireless transceiver located near a target,
or manually if attacker can steal the phone that has been targeted.  

Since 2019, attackers have been able to install spyware on smartphones with a missed call on WhatsApp,
including delete the record of the missed call, making it impossible for the owner to know anything is amiss.
Another way is by simply sending a message to a phone that produces no notification.  

In the latest versions of spyware does not require the user to do anything. All that is required for a
successful spyware attack and installation is having a particular vulnerable app or OS installed on the device,
such as vulnerabilities in the iMessage service in iPhones which allows for infection by simply receiving a message.
This is known as a zero-click exploit.     

Once installed, spyware malware can theoretically harvest any data from the device and transmit
it back to the attacker. It can steal photos and videos, recordings, location records, communications,
web searches, passwords, call logs and social media posts.
It also has the capability to activate cameras and microphones for real-time surveillance
without the permission or knowledge of the user.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Delivery |
| Surface | Mobile, Mobile::Android, Mobile::iOS, Windows::Desktop, Mobile::iPadOS |
| Actors | [Enterprise] MuddyWater, MuddyWater |
| ATT&CK | [`T1512`](https://attack.mitre.org/techniques/T1512) Mobile : Video Capture<br>[`T1582`](https://attack.mitre.org/techniques/T1582) Mobile : SMS Control<br>[`T1513`](https://attack.mitre.org/techniques/T1513) Mobile : Screen Capture<br>[`T1517`](https://attack.mitre.org/techniques/T1517) Mobile : Access Notifications<br>[`T1429`](https://attack.mitre.org/techniques/T1429) Mobile : Audio Capture<br>[`T1643`](https://attack.mitre.org/techniques/T1643) Mobile : Generate Traffic from Victim |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries can abuse iOS or Android devices which are vulnerable
to a zero-click or zero-day exploitation, without user intervention.

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>Android attack using app<br>running on emulator"])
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
    class kc7,kc18 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Alter behavior<br>Information Disclosure<br>Modify configuration<br>Modify data<br>Software installation<br>Tampering | Influence or alter human behavior<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify stored data or content<br>Software installation or code modification<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1517`](https://attack.mitre.org/techniques/T1517) | Mobile : Access Notifications | Credential Access, Collection | *No rule* | Adversaries may collect data within notifications sent by the operating system or other applications. |
| [`T1429`](https://attack.mitre.org/techniques/T1429) | Mobile : Audio Capture | Collection | *No rule* | Adversaries may capture audio to collect information by leveraging standard operating system APIs of a mobile device. |
| [`T1512`](https://attack.mitre.org/techniques/T1512) | Mobile : Video Capture | Collection | *No rule* | An adversary can leverage a device’s cameras to gather information by capturing video recordings. |
| [`T1513`](https://attack.mitre.org/techniques/T1513) | Mobile : Screen Capture | Collection | *No rule* | Adversaries may use screen capture to collect additional information about a target device, such as applications running in the foreground, user data, credentials, or other sensitive information. |
| [`T1582`](https://attack.mitre.org/techniques/T1582) | Mobile : SMS Control | Impact | *No rule* | Adversaries may delete, alter, or send SMS messages without user authorization. |
| [`T1643`](https://attack.mitre.org/techniques/T1643) | Mobile : Generate Traffic from Victim | Impact | *No rule* | Adversaries may generate outbound traffic from devices. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Mobile device compromised by spyware app
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr1{{"Mobile device compromised<br>by spyware app"}}
        thr2{{"GodFather Banking Trojan"}}
        thr3{{"Spearphishing Link"}}
        thr4{{"Spearphishing Attachment"}}
    end
    subgraph lane2["Defense Evasion"]
        thr5{{"Android attack using app<br>running on emulator"}}
    end
    subgraph lane3["Objectives"]
        thr6{{"Mobile malware attacks<br>targeting iOS"}}
    end
    thr2 -.->|"enabled"| thr1
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr2
    thr2 <-.->|"synergize"| thr5
    thr6 -->|"precedes"| thr1
    thr6 -->|"precedes"| thr3
    thr6 -->|"precedes"| thr4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://googleprojectzero.blogspot.com/2023/03/multiple-internet-to-baseband-ote-rce.html](https://googleprojectzero.blogspot.com/2023/03/multiple-internet-to-baseband-ote-rce.html) |
| Public | 2 | [https://www.kaspersky.com/resource-center/definitions/what-is-zero-click-malware](https://www.kaspersky.com/resource-center/definitions/what-is-zero-click-malware) |
| Public | 3 | [https://www.techrepublic.com/article/packaged-zero-day-vulnerabilities-android-attacks/](https://www.techrepublic.com/article/packaged-zero-day-vulnerabilities-android-attacks/) |
| Public | 4 | [https://citizenlab.ca/2023/09/blastpass-nso-group-iphone-zero-click-zero-day-exploit-captured-in-the-wild/](https://citizenlab.ca/2023/09/blastpass-nso-group-iphone-zero-click-zero-day-exploit-captured-in-the-wild/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `99c78650-8e19-4756-90fb-2573242577ca` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-09-12` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
