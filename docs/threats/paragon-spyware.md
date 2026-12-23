[Catalogue](../README.md) / [Threat vectors](README.md)

# Paragon Spyware

*Threat vector · `threat::1.0` · version 1 · modified 2025-03-26 · TLP:CLEAR*

Paragon Spyware, also known as Graphite, is a sophisticated surveillance tool developed 
by Paragon Solutions, an Israeli company founded in 2019. This spyware is designed to infiltrate 
encrypted messaging apps such as WhatsApp, Signal, Facebook Messenger, and Gmail, allowing 
law enforcement and intelligence agencies to intercept private communications.    

## Key Features    

- **Zero-Click Exploit**: Graphite uses a "zero-click" method, meaning it can infect 
a device without any action from the target.
- **WhatsApp Vulnerability**: The spyware exploits a vulnerability in WhatsApp, 
using a malicious PDF file to gain access to the device.
- **Data Extraction**: Once installed, Graphite can extract stored files, photos, 
and monitor communications across various platforms.
- **Cloud Upload**: The extracted data is uploaded to a cloud server, leaving no 
traces on the infected device.
- **Sandbox Escape**: The spyware can escape the Android sandbox to compromise other 
apps on the targeted devices.    

## Recent Developments    

In January 2025, WhatsApp patched a zero-day vulnerability that was being exploited 
by Paragon Spyware. The company notified approximately 90 Android users from over 
20 countries who were targeted, including journalists and activists.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Mobile, Mobile::iOS, Mobile::Android, Mobile::iPadOS, Entra ID |
| ATT&CK | [`T1430`](https://attack.mitre.org/techniques/T1430) Mobile : Location Tracking<br>[`T1636.003`](https://attack.mitre.org/techniques/T1636/003) Mobile : Contact List<br>[`T1189`](https://attack.mitre.org/techniques/T1189) Drive-by Compromise<br>[`T1513`](https://attack.mitre.org/techniques/T1513) Mobile : Screen Capture<br>[`T1633`](https://attack.mitre.org/techniques/T1633) Mobile : Virtualization/Sandbox Evasion<br>[`T1068`](https://attack.mitre.org/techniques/T1068) Exploitation for Privilege Escalation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attackers add targets to a WhatsApp group and send a PDF file. When the device automatically 
processes the PDF, it exploits a vulnerability to load the Graphite spyware

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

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
        kc6(["Persistence<br>this threat"])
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
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Competitive disadvantage<br>Data Breach<br>IP Loss<br>Identity Theft | Loss of competitive advantage<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Spoofing<br>Tampering<br>Information Disclosure<br>Software installation | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Software installation or code modification |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1189`](https://attack.mitre.org/techniques/T1189) | Drive-by Compromise | Initial Access | *No rule* | Adversaries may gain access to a system through a user visiting a website over the normal course of browsing. |
| [`T1068`](https://attack.mitre.org/techniques/T1068) | Exploitation for Privilege Escalation | Privilege Escalation | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. |
| [`T1430`](https://attack.mitre.org/techniques/T1430) | Mobile : Location Tracking | Discovery, Collection | *No rule* | Adversaries may track a device’s physical location through use of standard operating system APIs via malicious or exploited applications on the compromised device. |
| [`T1513`](https://attack.mitre.org/techniques/T1513) | Mobile : Screen Capture | Collection | *No rule* | Adversaries may use screen capture to collect additional information about a target device, such as applications running in the foreground, user data, credentials, or other sensitive information. |
| [`T1636.003`](https://attack.mitre.org/techniques/T1636/003) | Mobile : Contact List | Collection | *No rule* | Adversaries may utilize standard operating system APIs to gather contact list data. |
| [`T1633`](https://attack.mitre.org/techniques/T1633) | Mobile : Virtualization/Sandbox Evasion | Defense Evasion | *No rule* | Adversaries may employ various means to detect and avoid virtualization and analysis environments. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.bleepingcomputer.com/news/security/whatsapp-patched-zero-day-flaw-used-in-paragon-spyware-attacks/](https://www.bleepingcomputer.com/news/security/whatsapp-patched-zero-day-flaw-used-in-paragon-spyware-attacks/) |
| Public | 2 | [https://www.schneier.com/blog/archives/2025/03/report-on-paragon-spyware.html](https://www.schneier.com/blog/archives/2025/03/report-on-paragon-spyware.html) |
| Public | 3 | [https://www.ynetnews.com/business/article/ryc4uibikl](https://www.ynetnews.com/business/article/ryc4uibikl) |
| Public | 4 | [https://citizenlab.ca/2025/03/a-first-look-at-paragons-proliferating-spyware-operations/](https://citizenlab.ca/2025/03/a-first-look-at-paragons-proliferating-spyware-operations/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `e1741a76-3df1-430a-8dda-5c6bc9c3e1dd` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-03-26` |
| Modified | `2025-03-26` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
