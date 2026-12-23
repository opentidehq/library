[Catalogue](../README.md) / [Threat vectors](README.md)

# C2 beaconing on specific time intervals

*Threat vector · `threat::1.0` · version 1 · modified 2025-08-26 · TLP:CLEAR*

C2 beaconing refers to the periodic communication between a compromised
system and a Command and Control (C2) server. The packets are sent from the
infected host to the C2 server at regular intervals, known as the `beacon
interval`, which can be down to the second to avoid suspicion. For example,
a Cobalt Strike beacon might have an average sleep of several seconds with
jitter added to disrupt the pattern. The compromised system, often is
referred as a "beacon" sends periodic signals or "beacons" to the C2 for
one of the following reasons ref [1].

- Check for new commands or updates
- Report back on its status or activities
- Receive instructions or configuration changes
- C2 beaconing on specific time intervals

To avoid detection, attackers often configure the compromised system to
beacon on specific time intervals.

### Possible C2 beaconing set-up

A threat actor can set C2 server to respond in one of the following ways.

- Fixed intervals: The beacon sends signals at fixed intervals, e.g., every
  5 minutes, 1 hour, or 24 hours.
- Randomised intervals: The beacon sends signals at randomised intervals,
  e.g., between 5-15 minutes, to make it harder to detect.
- Scheduled intervals: The beacon sends signals at specific times, e.g.,
  during business hours or when the system is most active.

### Threat actor's purposes

Attackers can set a specific timing or rules in their Command and Control
servers depends on different reasons and goals.

- Evade detection: By beaconing at regular intervals, the attacker can avoid
  detection by security systems that rely on anomaly detection or behavioral
  analysis.
- Maintain stealth: By using fixed or randomized intervals, the attacker can
  make it harder for security teams to detect the beaconing activity.
- Conserve resources: By only communicating at specific intervals, the
  attacker can conserve resources, such as bandwidth and system resources,
  on the compromised system.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Exfiltration |
| Surface | Windows, Customer Support, Windows::Desktop |
| ATT&CK | [`T1205`](https://attack.mitre.org/techniques/T1205) Traffic Signaling<br>[`T1029`](https://attack.mitre.org/techniques/T1029) Scheduled Transfer |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor uses a compromised endpoint to set and monitor specific time
intervals known as beacons.

**Kill chain** (phase 16 of 18, stage Action on Objectives): … Lateral Movement → Collection → **Exfiltration** → Impact → Objectives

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
        kc8(["Command & Control<br>C2 domains point to<br>non-routable IP addresses"])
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
        kc16(["Exfiltration<br>this threat"])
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
    class kc16 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc16 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc8 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach | Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Dwelling<br>Information Disclosure | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Exfiltration | Techniques that result or aid in an attacker removing data from a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Customer Support | Customer support and helpdesk platforms |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1205`](https://attack.mitre.org/techniques/T1205) | Traffic Signaling | Persistence, Stealth, Command and Control | *No rule* | Adversaries may use traffic signaling to hide open ports or other malicious functionality used for persistence or command and control. |
| [`T1029`](https://attack.mitre.org/techniques/T1029) | Scheduled Transfer | Exfiltration | *No rule* | Adversaries may schedule data exfiltration to be performed only at certain times of day or at certain intervals. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of C2 beaconing on specific time intervals
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Command & Control"]
        thr2{{"C2 domains point to<br>non-routable IP addresses"}}
    end
    subgraph lane2["Exfiltration"]
        thr1{{"C2 beaconing on specific<br>time intervals"}}
    end
    thr1 ==>|"implemented"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://hunt.io/glossary/c2-beaconing](https://hunt.io/glossary/c2-beaconing) |
| Public | 2 | [https://systemweakness.com/detecting-malware-c2-traffic-a-step-by-step-guide-using-splunk-python-19a1b9500772](https://systemweakness.com/detecting-malware-c2-traffic-a-step-by-step-guide-using-splunk-python-19a1b9500772) |
| Public | 3 | [https://thecyberthrone.in/2025/07/05/nighteagle-apt-targeted-zero-day-exploitation-campaign](https://thecyberthrone.in/2025/07/05/nighteagle-apt-targeted-zero-day-exploitation-campaign) |
| Public | 4 | [https://securityonline.info/nighteagle-apt-group-soars-over-chinas-critical-tech-zero-days-exchange-exploits-and-tailored-espionage](https://securityonline.info/nighteagle-apt-group-soars-over-chinas-critical-tech-zero-days-exchange-exploits-and-tailored-espionage) |
| Public | 5 | [https://www.geeksforgeeks.org/ethical-hacking/beaconing-in-cyber-security](https://www.geeksforgeeks.org/ethical-hacking/beaconing-in-cyber-security) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `7b122bb4-fc13-438b-a052-4388c501ec59` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-08-22` |
| Modified | `2025-08-26` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
