[Catalogue](../README.md) / [Threat vectors](README.md)

# Rogue access point

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-24 · TLP:CLEAR*

A rogue access point (AP) is any wireless access point connected to a network without 
explicit authorization from network administrators. These unauthorized devices 
can be set up deliberately by attackers or unintentionally by employees, and they 
bypass the security controls and configurations established by IT teams, exposing 
the network to significant risks.

### How Rogue Access Points Work

- **Impersonation:** Rogue APs may mimic legitimate networks by copying the Service 
Set Identifier (SSID), tricking users into connecting to them.
- **Open Access:** Many operate without passwords or encryption, making them easy 
for devices to discover and connect to, but extremely vulnerable.
- **Traffic Interception:** Once connected, attackers can intercept all data transmitted, 
including credentials and confidential information, using packet sniffing tools.
- **Attack Platform:** They serve as a launchpad for further attacks such as man-in-the-middle (MitM), 
malware distribution, phishing, and ransomware deployment.

### Risks and Threats

- **Data Interception & Theft:** Sensitive information, such as login credentials, 
financial data, and confidential documents, can be captured.
- **Man-in-the-Middle Attacks:** Attackers can intercept, modify, or inject data 
into communications, hijack sessions, and steal credentials.
- **Malware Distribution:** Rogue APs can be used to distribute malware or ransomware 
to connected devices.
- **Credential Theft:** Users may unknowingly submit credentials to attackers.
- **Network Disruption:** Rogue APs can interfere with legitimate network operations, 
causing downtime and instability.
- **Regulatory Compliance Violations:** Industries with strict data regulations 
(e.g., healthcare, finance) risk non-compliance and potential fines if rogue APs are present.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Collection |
| Surface | Mobile, macOS, Windows, Linux, Mobile::Android, Mobile::iOS, Windows::Desktop, Mobile::iPadOS, Routers, File Sharing |
| ATT&CK | [`T0860`](https://attack.mitre.org/techniques/T0860) Industrial : Wireless Compromise<br>[`T1422.002`](https://attack.mitre.org/techniques/T1422/002) Mobile : Wi-Fi Discovery<br>[`T1638`](https://attack.mitre.org/techniques/T1638) Mobile : Adversary-in-the-Middle<br>[`T1557.004`](https://attack.mitre.org/techniques/T1557/004) Adversary-in-the-Middle: Evil Twin |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries must be within range of the target network to deploy or broadcast their 
rogue AP. This could mean physical access to the premises (to connect a device to 
the wired network) or being close enough to broadcast a Wi-Fi signal that clients 
can detect and join.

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
| Impact | Competitive disadvantage<br>Data Breach<br>Identity Theft<br>IP Loss<br>Reputational Damages | Loss of competitive advantage<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Dwelling<br>Information Disclosure<br>Spoofing<br>Tampering | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| Mobile | Mobile operating systems (Android, iOS) |
| macOS | Apple macOS operating systems (all versions) |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Mobile::iPadOS | Apple iPadOS (distinct from iOS for tablet devices) |
| Routers | Network routers |
| File Sharing | Cloud file sharing and storage services |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T0860`](https://attack.mitre.org/techniques/T0860) | Industrial : Wireless Compromise | Initial Access | *No rule* | Adversaries may perform wireless compromise as a method of gaining communications and unauthorized access to a wireless network. |
| [`T1557.004`](https://attack.mitre.org/techniques/T1557/004) | Adversary-in-the-Middle: Evil Twin | Credential Access, Collection | *No rule* | Adversaries may host seemingly genuine Wi-Fi access points to deceive users into connecting to malicious networks as a way of supporting follow-on behaviors such as [Network Sniffing](https://attack.mitre.org/techniques/T1040)… |
| [`T1422.002`](https://attack.mitre.org/techniques/T1422/002) | Mobile : Wi-Fi Discovery | Discovery | *No rule* | Adversaries may search for information about Wi-Fi networks, such as network names and passwords, on compromised systems. |
| [`T1638`](https://attack.mitre.org/techniques/T1638) | Mobile : Adversary-in-the-Middle | Collection | *No rule* | Adversaries may attempt to position themselves between two or more networked devices to support follow-on behaviors such as [Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002) or [Endpoint Denial of… |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.verimatrix.com/cybersecurity/knowledge-base/rogue-access-points-what-they-are-and-how-to-stop-them/](https://www.verimatrix.com/cybersecurity/knowledge-base/rogue-access-points-what-they-are-and-how-to-stop-them/) |
| Public | 2 | [https://www.accessagility.com/rogue-wifi-wireless-access-point-ap](https://www.accessagility.com/rogue-wifi-wireless-access-point-ap) |
| Public | 3 | [https://zimperium.com/glossary/rogue-access-point/](https://zimperium.com/glossary/rogue-access-point/) |
| Public | 4 | [https://jumpcloud.com/it-index/what-is-a-rogue-access-point](https://jumpcloud.com/it-index/what-is-a-rogue-access-point) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `bdb9fd43-a9f9-4026-84a5-0b52d3b0243b` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-24` |
| Modified | `2025-04-24` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
