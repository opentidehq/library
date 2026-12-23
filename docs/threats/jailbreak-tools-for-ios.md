[Catalogue](../README.md) / [Threat vectors](README.md)

# Jailbreak Tools for iOS

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-16 · TLP:CLEAR*

Jailbreaking an iPhone involves bypassing Apple's security restrictions to gain 
root access to the device, allowing users to install unauthorized apps, tweaks, 
and customizations. While this can provide enhanced functionality, it also introduces 
significant security risks. Below is an analysis of the threat vector associated 
with jailbreaking tools based on the provided sources.

### Jailbreaking Tools

Jailbreaking tools exploit vulnerabilities in iOS to remove Apple's restrictions. 
These tools vary depending on the iOS version and device type. For example:
- **Taurine** works for iOS 14.0–14.8.1.
- **Dopamine 2.x** supports iOS 15.0–16.6.1 on certain devices.
- **PaleRa1n** is used for older devices (A11 and below) running iOS 15–17.

These tools often leverage kernel vulnerabilities to enable capabilities such as 
tweak injection, theming, and sideloading apps.

### Types of jailbreaks:

1. Tethered jailbreak: Requires the device to be connected to a computer to boot into
    a jailbroken state.

2. Semi-tethered jailbreak: Allows the device to boot into a jailbroken state without
   being connected to a computer, but may require a computer to re-jailbreak the device
   after a reboot.

3. Untethered jailbreak: Allows the device to boot into a jailbroken state without being
   connected to a computer, and the jailbreak is preserved even after a reboot.

### Security Risks of Jailbreaking

1. **Exploitation of Vulnerabilities**:
  - Jailbreaking tools exploit known vulnerabilities in iOS, which inherently weakens 
  the device's security posture. Once jailbroken, the device becomes more susceptible 
  to malware and unauthorized access.

2. **Loss of System Integrity**:
  - Jailbreaking modifies the core system files, potentially leading to instability, 
  crashes, or bricking of the device.

3. **Exposure to Malicious Software**:
  - Many jailbreak tweaks and apps are distributed outside of Apple's App Store, 
  increasing the risk of installing malicious software.

4. **Bypassing Security Features**:
  - Features like Secure Enclave and sandboxing are compromised in a jailbroken 
  environment, exposing sensitive data such as passwords and encryption keys.

5. **No Official Support**:
  - Apple does not support jailbroken devices, leaving users without official updates 
  or security patches.

### Current Status of Jailbreak Tools
- For newer iOS versions (iOS 17 and 18), no full jailbreak tools are publicly available 
yet. However, semi-jailbreak solutions like MisakaX and Nugget exist for limited customization.
- Older versions (iOS 15 to 16) have stable jailbreaks like Dopamine and PaleRa1n with 
tweak support.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Mobile, Mobile::iOS, Mobile::iPadOS |
| ATT&CK | [`T1630.003`](https://attack.mitre.org/techniques/T1630/003) Mobile : Disguise Root/Jailbreak Indicators<br>[`T1398`](https://attack.mitre.org/techniques/T1398) Mobile : Boot or Logon Initialization Scripts |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** If adversaries have physical access to the device, they can install a jailbreaking tool
that include the neccesary exploit. If no physical access is available, it is possible
to exploit a zero-day vuln to bypass the device' security mechanisms.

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
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>Impairement<br>IP Loss<br>Lose Capabilities | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Spoofing<br>Tampering<br>Information Disclosure<br>Software installation | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Software installation or code modification |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1398`](https://attack.mitre.org/techniques/T1398) | Mobile : Boot or Logon Initialization Scripts | Persistence | *No rule* | Adversaries may use scripts automatically executed at boot or logon initialization to establish persistence. |
| [`T1630.003`](https://attack.mitre.org/techniques/T1630/003) | Mobile : Disguise Root/Jailbreak Indicators | Defense Evasion | *No rule* | An adversary could use knowledge of the techniques used by security software to evade detection. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://idevicecentral.com/jailbreak-tools/ios-jailbreak-tools/](https://idevicecentral.com/jailbreak-tools/ios-jailbreak-tools/) |
| Public | 2 | [https://github.com/iOS17/Jailbreak](https://github.com/iOS17/Jailbreak) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `024a10fb-fc65-485b-9d7c-98a2372d75c0` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-09` |
| Modified | `2025-04-16` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
