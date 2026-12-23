[Catalogue](../README.md) / [Threat vectors](README.md)

# GSM interception

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-16 · TLP:CLEAR*

GSM interception refers to the unauthorized capture and monitoring of communications 
(calls, SMS, and sometimes data) transmitted over GSM (Global System for Mobile Communications) 
networks. This threat vector exploits inherent weaknesses in the GSM protocol, outdated 
encryption algorithms, and the ability to impersonate legitimate network infrastructure.

## How GSM interception works

**Key Techniques:**

- **IMSI Catchers (Fake Base Stations):** Attackers deploy rogue base stations 
(often called IMSI catchers or Stingrays) that mimic legitimate cell towers. Mobile 
devices in the vicinity connect to these fake towers, allowing attackers to capture 
the International Mobile Subscriber Identity (IMSI), track users, and intercept communications.

- **Weak Encryption Algorithms:** Early GSM encryption standards, such as A5/1 and 
A5/2, are now considered weak and can be cracked with modest resources. Attackers 
can eavesdrop on calls and SMS by decrypting intercepted radio signals.

- **Man-in-the-Middle (MitM) Attacks:** By placing themselves between the mobile 
device and the legitimate network, attackers can intercept, alter, or inject communications, 
often without the user’s knowledge.

- **Signaling Exploits:** Vulnerabilities in GSM’s signaling protocols (like SS7) 
can be abused to redirect calls or SMS messages to an attacker, enabling interception 
even if the attacker is not physically near the target.

## Threat impact

- **Eavesdropping:** Attackers can listen to phone calls and read SMS messages, 
compromising user privacy and potentially exposing sensitive or confidential information.

- **Location Tracking:** By capturing IMSI and other identifiers, attackers can 
track a user’s movements in real time.

- **Data Manipulation:** In MitM scenarios, attackers can alter messages or inject 
malicious content during transmission.

- **Fraud and Identity Theft:** Intercepted communications can be used for social 
engineering, phishing, or unauthorized access to accounts (e.g., intercepting SMS-based 
two-factor authentication).

## Real-world examples

- **Commercial Surveillance Devices:** Commercially available devices can intercept 
GSM traffic, extract encryption keys, and monitor communications. These devices 
are used by law enforcement, intelligence agencies, and sometimes by criminals to 
conduct surveillance or steal information.

- **Notorious Attacks:** There have been documented cases where attackers used GSM 
interception to gain access to bank accounts by intercepting SMS-based authentication codes.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Collection |
| Surface | Mobile, Mobile::Android, Mobile::iOS, Mobile::iPadOS, File Sharing |
| ATT&CK | [`T1638`](https://attack.mitre.org/techniques/T1638) Mobile : Adversary-in-the-Middle<br>[`T1040`](https://attack.mitre.org/techniques/T1040) Network Sniffing<br>[`T1589`](https://attack.mitre.org/techniques/T1589) Gather Victim Identity Information<br>[`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need specialized hardware such as passive or active GSM interceptors 
(e.g., IMSI catchers, fake base stations). These devices can mimic legitimate cell 
towers and force nearby mobile phones to connect, enabling interception of communications.

**Kill chain** (phase 15 of 18, stage Action on Objectives): … Credential Access → Lateral Movement → **Collection** → Exfiltration → Impact …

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
        kc15(["Collection<br>this threat"])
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
    class kc15 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc15 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>IP Loss<br>Nuisance<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Dwelling<br>Hardware tampering<br>Information Disclosure<br>Infrastructure Compromise<br>Spoofing | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Hardware tampering or physical alteration<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |
| File Sharing | Cloud file sharing and storage services |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1589`](https://attack.mitre.org/techniques/T1589) | Gather Victim Identity Information | Reconnaissance | *No rule* | Adversaries may gather information about the victim's identity that can be used during targeting. |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1040`](https://attack.mitre.org/techniques/T1040) | Network Sniffing | Credential Access, Discovery | *No rule* | Adversaries may passively sniff network traffic to capture information about an environment, including authentication material passed over the network. |
| [`T1638`](https://attack.mitre.org/techniques/T1638) | Mobile : Adversary-in-the-Middle | Collection | *No rule* | Adversaries may attempt to position themselves between two or more networked devices to support follow-on behaviors such as [Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002) or [Endpoint Denial of… |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://arstechnica.com/tech-policy/2013/09/meet-the-machines-that-steal-your-phones-data/](https://arstechnica.com/tech-policy/2013/09/meet-the-machines-that-steal-your-phones-data/) |
| Public | 2 | [https://blog.telco-sec.com/gsm-vulnerabilities-attack-vectors](https://blog.telco-sec.com/gsm-vulnerabilities-attack-vectors) |
| Public | 3 | [https://bluegoatcyber.com/blog/cybersecurity-vulnerabilities-with-gsm/](https://bluegoatcyber.com/blog/cybersecurity-vulnerabilities-with-gsm/) |
| Public | 4 | [https://www.sciencedirect.com/topics/computer-science/interception-attack](https://www.sciencedirect.com/topics/computer-science/interception-attack) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `5238718b-13c4-46d7-a84c-d29c77e5d801` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-16` |
| Modified | `2025-04-16` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
