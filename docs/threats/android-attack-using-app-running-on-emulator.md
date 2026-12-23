[Catalogue](../README.md) / [Threat vectors](README.md)

# Android attack using app running on emulator

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-14 · TLP:CLEAR*

The threat vector involves exploiting emulated environments to bypass security measures, 
automate malicious activities, and manipulate app behavior. Below are key aspects 
of this threat:

## How the Attack Works
1. **Exploitation of Emulators**:
  - Android emulators like NoxPlayer, BlueStacks, or custom emulator farms are 
  used by attackers to mimic legitimate devices and bypass app security mechanisms.
  - Emulators provide attackers with a controlled environment to test and refine 
  their techniques before deploying them at scale.

2. **Fraudulent Activities**:
  - **Spoofing Device Identifiers**: Attackers use emulators to replicate legitimate 
  device identifiers (e.g., IMEI, OS version) obtained through malware or phishing 
  attacks, making fraudulent transactions appear genuine.
  - **Automation**: Scripts and automation frameworks enable large-scale fraud, 
  such as creating fake accounts, performing unauthorized transactions, or bypassing 
  authentication systems.
  - **Data Manipulation**: Emulators allow attackers to intercept and modify app 
  data or API calls for malicious purposes.

3. **Advanced Techniques**:
  - **Runtime Hooks**: Tools like Frida are used to hook into app functions dynamically, 
  altering system properties (e.g., `ro.kernel.qemu`) to make the emulator appear 
  as a physical device.
  - **Customized Emulator Farms**: Organized groups deploy emulator farms with 
  dozens of emulators to cycle through spoofed devices rapidly, avoiding detection 
  and maximizing fraud efficiency.

## Common Attack Scenarios
- **Financial Fraud**: Emulator farms have been used to steal millions from banks 
by automating fraudulent transactions while evading detection systems.
- **API Abuse**: Attackers reverse-engineer apps running on emulators to exploit 
APIs for unauthorized access or data theft.
- **App Tampering**: Emulators facilitate code injection or reverse engineering 
to modify app functionality and compromise security features.

## Key Components Used in These Attacks
- Access to compromised credentials (usernames/passwords) and device identifiers.
- Custom scripts for network interception and API manipulation.
- Cycling of spoofed devices to evade detection and maintain operational stealth.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Mobile, Mobile::Android, Mobile::iPadOS |
| ATT&CK | [`T1626`](https://attack.mitre.org/techniques/T1626) Mobile : Abuse Elevation Control Mechanism<br>[`T1633`](https://attack.mitre.org/techniques/T1633) Mobile : Virtualization/Sandbox Evasion<br>[`T1417`](https://attack.mitre.org/techniques/T1417) Mobile : Input Capture<br>[`T1635`](https://attack.mitre.org/techniques/T1635) Mobile : Steal Application Access Token<br>[`T1426`](https://attack.mitre.org/techniques/T1426) Mobile : System Information Discovery<br>[`T0869`](https://attack.mitre.org/techniques/T0869) Industrial : Standard Application Layer Protocol<br>[`T1641`](https://attack.mitre.org/techniques/T1641) Mobile : Data Manipulation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries require users to download emulators that have been
compromised or misconfigured and through these, they can carry
out malicious activities.

**Kill chain** (phase 7 of 18, stage Initial Foothold): … Exploitation → Persistence → **Defense Evasion** → Command & Control → Pivoting …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>GodFather Banking Trojan<br>+3"])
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
    class kc7 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc7 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>IP Loss<br>Nuisance<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Information Disclosure<br>Modify configuration<br>Modify data<br>Software installation<br>Tampering<br>Dwelling | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify stored data or content<br>Software installation or code modification<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Active or passive extended presence in the target, which performs adversarial operations continuously. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1626`](https://attack.mitre.org/techniques/T1626) | Mobile : Abuse Elevation Control Mechanism | Privilege Escalation | *No rule* | Adversaries may circumvent mechanisms designed to control elevated privileges to gain higher-level permissions. |
| [`T1417`](https://attack.mitre.org/techniques/T1417) | Mobile : Input Capture | Credential Access, Collection | *No rule* | Adversaries may use methods of capturing user input to obtain credentials or collect information. |
| [`T1635`](https://attack.mitre.org/techniques/T1635) | Mobile : Steal Application Access Token | Credential Access | *No rule* | Adversaries can steal user application access tokens as a means of acquiring credentials to access remote systems and resources. |
| [`T1426`](https://attack.mitre.org/techniques/T1426) | Mobile : System Information Discovery | Discovery | *No rule* | Adversaries may attempt to get detailed information about a device’s operating system and hardware, including versions, patches, and architecture. |
| [`T0869`](https://attack.mitre.org/techniques/T0869) | Industrial : Standard Application Layer Protocol | Command and Control | *No rule* | Adversaries may establish command and control capabilities over commonly used application layer protocols such as HTTP(S), OPC, RDP, telnet, DNP3, and modbus. |
| [`T1641`](https://attack.mitre.org/techniques/T1641) | Mobile : Data Manipulation | Impact | *No rule* | Adversaries may insert, delete, or alter data in order to manipulate external outcomes or hide activity. |
| [`T1633`](https://attack.mitre.org/techniques/T1633) | Mobile : Virtualization/Sandbox Evasion | Defense Evasion | *No rule* | Adversaries may employ various means to detect and avoid virtualization and analysis environments. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Android attack using app running on emulator
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"GodFather Banking Trojan"}}
        thr3{{"Spearphishing Link"}}
        thr4{{"Spearphishing Attachment"}}
        thr5{{"Mobile device compromised<br>by spyware app"}}
    end
    subgraph lane2["Defense Evasion"]
        thr1{{"Android attack using app<br>running on emulator"}}
    end
    thr2 <-.->|"synergize"| thr1
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr2
    thr2 -.->|"enabled"| thr5
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://fingerprint.com/blog/android-emulator-tamper-fraud-detection/](https://fingerprint.com/blog/android-emulator-tamper-fraud-detection/) |
| Public | 2 | [https://www.infosecinstitute.com/resources/general-security/mobile-emulator-farms-what-are-they-and-how-they-work/](https://www.infosecinstitute.com/resources/general-security/mobile-emulator-farms-what-are-they-and-how-they-work/) |
| Public | 3 | [https://doverunner.com/blogs/tips-for-protecting-apps-from-attacks-with-android-emulator-detection/](https://doverunner.com/blogs/tips-for-protecting-apps-from-attacks-with-android-emulator-detection/) |
| Public | 4 | [https://www.claranet.com/uk/blog/bypassing-hardened-android-applications/](https://www.claranet.com/uk/blog/bypassing-hardened-android-applications/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4a4a7c81-ca98-4761-8f23-7ef6354e9d1c` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-10` |
| Modified | `2025-04-14` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
