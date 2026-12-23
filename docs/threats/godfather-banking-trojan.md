[Catalogue](../README.md) / [Threat vectors](README.md)

# GodFather Banking Trojan

*Threat vector · `threat::1.0` · version 1 · modified 2025-09-17 · TLP:CLEAR*

The GodFather malware is a highly advanced Android banking trojan that has evolved 
into one of the most effective and disruptive mobile threats targeting financial, 
banking, and cryptocurrency applications globally.

### Main Threat Vectors

- **On-Device Virtualization**: GodFather’s core tactic is deploying a virtualization 
framework on infected Android devices. It creates a virtual environment into which 
it loads real banking or crypto apps. When a legitimate app is launched, the user 
is redirected invisibly to the app’s clone running inside the sandbox, allowing 
the malware to monitor every action, tap, and credential input in real-time.
- **Overlay Attacks**: Beyond virtualization, GodFather can also display fake overlays 
that look identical to lock screens or login pages, capturing PINs, patterns, or 
passwords as users enter them, further compromising device and account security.
- **Hooking and Network Interception**: The malware uses the Xposed framework to 
hook into the OkHttp network library, which is utilized by many Android apps, thus 
logging network requests and credentials.

### Infection and Evasion

- **Infection Chain**: Typically distributed as trojanized or impersonated apps 
(e.g., fake music downloaders or bogus “Google Protect” apps), GodFather prompts 
users to grant invasive permissions for storage, SMS, contacts, and especially accessibility 
services.
- **Bypassing Security**: It employs advanced ZIP manipulation and code shifting 
to the Java layer to bypass static analysis tools. It also hooks Android APIs such 
as `getEnabledAccessibilityServiceList` to hide from anti-malware scans.
- **Command Capabilities**: Once active, it supports a broad command set for attackers, 
including remote control to simulate gestures, manipulate settings, execute overlay 
attacks, log keystrokes, and exfiltrate a wide range of sensitive data.

### Targets and Impact

- **Scope**: GodFather targets over 484 of the world’s most popular financial and 
cryptocurrency apps, with campaigns observed in Europe, the U.S., Canada, Asia, 
and the Middle East.
- **Consequences**: It can lead to severe financial loss, reputational damage, operational 
disruption, and regulatory fines for both consumers and organizations. The malware 
is particularly dangerous in BYOD enterprise environments, as it can compromise 
corporate data if personal devices are infected.
- **Stealth**: The virtualization attack results in “perfect deception,” as users 
interact with their real apps, making visual or user-driven detection virtually 
impossible.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Delivery |
| Surface | Mobile, Mobile::Android |
| Actors | DarkHotel, [Enterprise] Saint Bear |
| ATT&CK | [`T1055`](https://attack.mitre.org/techniques/T1055) Process Injection<br>[`T1497`](https://attack.mitre.org/techniques/T1497) Virtualization/Sandbox Evasion<br>[`T1056.001`](https://attack.mitre.org/techniques/T1056/001) Input Capture: Keylogging |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries achieve granting AccessibilityService permissions to GodFather
malware primarily through social engineering techniques that trick users into
enabling these permissions.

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
    class kc7 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Monetary Loss<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Spoofing<br>Tampering<br>Information Disclosure<br>Elevation of privilege | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Very Likely | Highly probable - 80-95% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::Android | Google Android mobile operating system (all versions) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| DarkHotel | `misp::b8c8b96d-61e6-47b1-8e38-fd8ad5d9854d` | misp | Kaspersky described DarkHotel in a 2014 report as: '... |
| [[Enterprise] Saint Bear](https://attack.mitre.org/groups/G1031)<br>*also Storm-0587, TA471, UAC-0056, Lorec53* | `att&ck::G1031` | att&ck | [Saint Bear](https://attack.mitre.org/groups/G1031) is a Russian-nexus threat actor active since early 2021, primarily targeting entities in Ukraine and Georgia. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1055`](https://attack.mitre.org/techniques/T1055) | Process Injection | Privilege Escalation, Stealth | *No rule* | Adversaries may inject code into processes in order to evade process-based defenses as well as possibly elevate privileges. |
| [`T1497`](https://attack.mitre.org/techniques/T1497) | Virtualization/Sandbox Evasion | Stealth, Discovery | *No rule* | Adversaries may employ various means to detect and avoid virtualization and analysis environments. |
| [`T1056.001`](https://attack.mitre.org/techniques/T1056/001) | Input Capture: Keylogging | Credential Access, Collection | *No rule* | Adversaries may log user keystrokes to intercept credentials as the user types them. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of GodFather Banking Trojan
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr1{{"GodFather Banking Trojan"}}
        thr2{{"Spearphishing Link"}}
        thr3{{"Spearphishing Attachment"}}
        thr5{{"Mobile device compromised<br>by spyware app"}}
    end
    subgraph lane2["Defense Evasion"]
        thr4{{"Android attack using app<br>running on emulator"}}
    end
    thr2 -->|"precedes"| thr1
    thr3 -->|"precedes"| thr1
    thr1 <-.->|"synergize"| thr4
    thr1 -.->|"enabled"| thr5
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `succeeds` | [Spearphishing Link](spearphishing-link.md) | sequence | Attacker must be able to compromise the username and password of a valid account. |
| `succeeds` | [Spearphishing Attachment](spearphishing-attachment.md) | sequence | Attacker must be able to compromise the username and password of a valid account. |
| `synergize` | [Android attack using app running on emulator](android-attack-using-app-running-on-emulator.md) | support | Adversaries require users to download emulators that have been compromised or misconfigured and through these, they can carry out malicious activities. |
| `enabled` | [Mobile device compromised by spyware app](mobile-device-compromised-by-spyware-app.md) | support | Adversaries can abuse iOS or Android devices which are vulnerable to a zero-click or zero-day exploitation, without user intervention. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://securityaffairs.com/179191/malware/godfather-android-trojan-uses-virtualization-to-hijack-banking-and-crypto-apps.html](https://securityaffairs.com/179191/malware/godfather-android-trojan-uses-virtualization-to-hijack-banking-and-crypto-apps.html) |
| Public | 2 | [https://zimperium.com/blog/your-mobile-app-their-playground-the-dark-side-of-the-virtualization](https://zimperium.com/blog/your-mobile-app-their-playground-the-dark-side-of-the-virtualization) |
| Public | 3 | [https://www.americanbanker.com/news/godfather-malware-poses-new-threat-to-android-banking-apps](https://www.americanbanker.com/news/godfather-malware-poses-new-threat-to-android-banking-apps) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `46a79e6f-3df1-4332-a452-3f1fe83bdaf3` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-09-17` |
| Modified | `2025-09-17` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
