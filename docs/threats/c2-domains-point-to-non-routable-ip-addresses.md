[Catalogue](../README.md) / [Threat vectors](README.md)

# C2 domains point to non-routable IP addresses

*Threat vector · `threat::1.0` · version 1 · modified 2025-08-28 · TLP:CLEAR*

The attackers may configure their own C2 domain to point to a non-internet
routable address, localhost (127.0.0.1) or RFC1918 (private) IP addresses [1]. 
By doing so, the underlying IP C2 infrastructure remains hidden, allowing
the threat actor to remain undetected for longer period of time until they
decide to engage infected hosts by changing the DNS A record to point the
actual C2 server.

One of the top threat actor groups is observed to use multiple malicious
domains which are resolving to non-routable addresses (like `127.0.0.1`).
During inactive periods of time, the goal of this technique is to mask the
location of the Command and Control server. Analysis indicates attacks
predominantly occur during night hours in China, originating likely from
North America, and are precisely timed to avoid detection ref [2], [3].     

Evasion of detection - when a threat actor uses this technique, they could 
evade detection by traditional network security monitoring tools and rules, 
which typically focus on outgoing (victim network -> internet) traffic.

Avoiding C2 Indicator of Compromise (IoC) detections - when the threat actor 
has a suspicion of being detected or the C2 IP has been exposed, they may 
change the C2 domain DNS record to a non-routable one while setting up new 
infrastructure.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Command & Control |
| Surface | Windows, Linux, macOS, Log Management |
| Actors | NightEagle |
| ATT&CK | [`T1568`](https://attack.mitre.org/techniques/T1568) Dynamic Resolution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The threat actor needs to have control over the DNS infrastructure that
resolves the C2 domain.

**Kill chain** (phase 8 of 18, stage Initial Foothold): … Persistence → Defense Evasion → **Command & Control** → Pivoting → Discovery …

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
        kc8(["Command & Control<br>this threat"])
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
        kc16(["Exfiltration<br>C2 beaconing on specific<br>time intervals"])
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
    class kc8 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc8 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc16 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Impairement<br>Lose Capabilities | Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Spoofing | Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Command & Control | Techniques that allow attackers to communicate with controlled systems within a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Log Management | Dedicated log management and log aggregation solutions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| NightEagle | `misp::1b54a3c1-023b-4a3c-8f11-50d811cced88` | misp | NightEagle is an advanced Threat Actor that targeted China's High-Tech Industry and Military Organisation, leveraging sophisticated techniques, 0 days, and specialized detection avoiding malware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1568`](https://attack.mitre.org/techniques/T1568) | Dynamic Resolution | Command and Control | *No rule* | Adversaries may dynamically establish connections to command and control infrastructure to evade common detections and remediations. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of C2 domains point to non-routable IP addresses
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Command & Control"]
        thr1{{"C2 domains point to<br>non-routable IP addresses"}}
    end
    subgraph lane2["Exfiltration"]
        thr2{{"C2 beaconing on specific<br>time intervals"}}
    end
    thr2 ==>|"implemented"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [C2 beaconing on specific time intervals](c2-beaconing-on-specific-time-intervals.md) | atomicity | C2 beaconing on specific intervals can be a related threat vector to additional threat actor's technique like point the C2 domain to private IP address for obfuscation purposes. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ctfiot.com/259781.html](https://www.ctfiot.com/259781.html) |
| Public | 2 | [https://cyberpress.org/nighteagle-apt-breaches-industrial-networks](https://cyberpress.org/nighteagle-apt-breaches-industrial-networks) |
| Public | 3 | [https://otx.alienvault.com/pulse/68684083b180ae933649d3ee](https://otx.alienvault.com/pulse/68684083b180ae933649d3ee) |
| Public | 4 | [https://www.geeksforgeeks.org/computer-networks/non-routable-address-space](https://www.geeksforgeeks.org/computer-networks/non-routable-address-space) |
| Public | 5 | [https://www.the-next-tech.com/security/non-routable-ip-addresses](https://www.the-next-tech.com/security/non-routable-ip-addresses) |
| Public | 6 | [https://www.corgi-corp.com/post/malicious-c2-domains-how-to-stomp-a-moving-target](https://www.corgi-corp.com/post/malicious-c2-domains-how-to-stomp-a-moving-target) |
| Public | 7 | [https://github.com/RedDrip7/NightEagle_Disclose/blob/main/Exclusive%20disclosure%20of%20the%20attack%20activities%20of%20the%20APT%20group%20NightEagle.pdf](https://github.com/RedDrip7/NightEagle_Disclose/blob/main/Exclusive%20disclosure%20of%20the%20attack%20activities%20of%20the%20APT%20group%20NightEagle.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `ddab407e-d09d-4804-a4af-c11213553146` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-08-27` |
| Modified | `2025-08-28` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
