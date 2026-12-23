[Catalogue](../README.md) / [Threat vectors](README.md)

# iOS Trojan harvesting facial recognition data

*Threat vector · `threat::1.0` · version 1 · modified 2024-07-30 · TLP:CLEAR*

The GoldPickaxe Malware Analysis provides an in-depth look at the capabilities of 
a new iOS Trojan named GoldPickaxe.iOS, which is part of a broader suite of malware 
developed by the Chinese-speaking cybercriminal group codenamed GoldFactory.  

GoldPickaxe.iOS is capable of collecting sensitive data, including facial recognition 
data, identity documents, and SMS messages. The Android version, GoldPickaxe.Android, 
shares similar functionalities. The malware exploits AI-driven face-swapping services 
to create deepfakes, enabling unauthorized access to victims' banking accounts, 
a novel technique in cyber theft.  

The initial distribution methods for GoldPickaxe.iOS include:

- Apple's TestFlight platform, where they trick users to download a TestFlight
  app from hxxps://testflight.apple[.]com/join/&lt;ID>.

- Use of social engineering to install a Mobile Device Management (MDM) profile on
  user devices, granting them full control. At any time only one MDM profile can
  be active, but to have several MDM profiles installed in the device is possible.  

The infection chain involves several steps, including receiving a link that leads 
to a fraudulent website, being prompted to install an MDM profile, and granting 
the adversaries control over the device. Once installed, the malware can perform
various malicious activities, including tracking, remote wiping, and installing
additional apps without the user's consent.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Execution |
| Surface | Mobile, Mobile::Android, Mobile::iOS, Entra ID, Mobile::iPadOS |
| ATT&CK | [`T1566.001`](https://attack.mitre.org/techniques/T1566/001) Phishing: Spearphishing Attachment<br>[`T1566.002`](https://attack.mitre.org/techniques/T1566/002) Phishing: Spearphishing Link<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1404`](https://attack.mitre.org/techniques/T1404) Mobile : Exploitation for Privilege Escalation |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must have a well-crafted phishing or smishing campaign that impersonates 
government authorities and popular messaging applications to trick victims into 
downloading and installing the malicious MDM profile.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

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
        kc12(["Execution<br>this threat"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Identity Theft<br>IP Loss<br>Reputational Damages | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Alter behavior<br>Dwelling<br>Elevation of privilege<br>Software installation<br>Spoofing | Influence or alter human behavior<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Software installation or code modification<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1566.001`](https://attack.mitre.org/techniques/T1566/001) | Phishing: Spearphishing Attachment | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious attachment in an attempt to gain access to victim systems. |
| [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) | Phishing: Spearphishing Link | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. |
| [`T1404`](https://attack.mitre.org/techniques/T1404) | Mobile : Exploitation for Privilege Escalation | Privilege Escalation | *No rule* | Adversaries may exploit software vulnerabilities in order to elevate privileges. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.group-ib.com/blog/goldfactory-ios-trojan/](https://www.group-ib.com/blog/goldfactory-ios-trojan/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `9e93dc4d-486b-43b7-aab7-d3a336a6a72e` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-07-19` |
| Modified | `2024-07-30` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
