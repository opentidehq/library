[Catalogue](../README.md) / [Threat vectors](README.md)

# ICMP tasking with TCP response on network devices

*Threat vector · `threat::1.0` · version 1 · modified 2026-06-18 · TLP:CLEAR*

LINE VIPER implements a sophisticated alternative command and
control mechanism that uses ICMP (Internet Control Message Protocol)
for receiving tasking commands and raw TCP connections for
responding with results [1]. This dual-protocol approach provides
operational flexibility and defence evasion capabilities.

#### Protocol Design

The ICMP-based C2 channel operates through a split-protocol design
where incoming tasking and outgoing responses use different network
protocols [1]:

**Incoming Tasking (ICMP):** The malware monitors for specially
crafted ICMP packets that contain encrypted tasking commands. ICMP
is commonly used for network diagnostics (ping, traceroute) and is
typically allowed through firewalls, making it an ideal covert
channel. The use of ICMP for tasking allows the attacker to send
commands without establishing TCP connections, reducing the network
footprint.

**Outgoing Responses (Raw TCP):** Rather than responding via ICMP,
LINE VIPER sends results back over raw TCP connections. This
asymmetric approach provides several advantages:
- TCP provides reliable delivery for potentially large result sets
- Raw TCP sockets allow arbitrary port selection
- Separation of inbound and outbound protocols complicates analysis

#### Port Usage and Network Behaviour

LINE VIPER responds to ICMP tasking via raw TCP using
high-ephemeral ports [1]. Ephemeral ports are typically in the
range 32768-65535 on Linux systems. The use of high-ephemeral ports
provides several operational security benefits:

- **Dynamic Selection:** Different ephemeral ports can be used for
  each response, avoiding patterns that could be detected through
  long-term network monitoring.

- **Legitimate Appearance:** High-ephemeral ports are commonly used
  for outbound connections from network devices, making the traffic
  appear normal.

- **Firewall Traversal:** Most firewall configurations allow
  outbound connections on ephemeral ports, as blocking them would
  break legitimate functionality.

#### Encryption and Authentication

Like the WebVPN-based C2 channel, the ICMP/TCP method implements
strong cryptographic protections [1]:

- **Per-Request AES Encryption:** Tasking commands received via
  ICMP are encrypted using AES with unique symmetric keys for each
  request. This prevents replay attacks and ensures confidentiality.

- **RSA Key Exchange:** LINE VIPER uses per-victim RSA public keys
  to perform symmetric key exchange. This ensures that only the
  actor with the corresponding private key can decrypt and verify
  tasking commands.

- **Victim-Specific Tokens:** Environmental keying through
  victim-specific tokens ensures that captured ICMP tasking packets
  cannot be replayed against different devices or at different
  times.

#### Operational Advantages

The ICMP-based tasking mechanism provides several advantages for
the attacker [1]:

- **Stealth:** ICMP traffic is common in networks and often not
  logged or inspected as thoroughly as application-layer protocols.

- **Resilience:** Provides an alternative C2 channel if WebVPN-
  based communication is detected or blocked.

- **Flexibility:** ICMP packets can often reach devices even when
  normal network access is restricted, as ICMP is essential for
  network diagnostics.

- **Protocol Confusion:** The split-protocol design (ICMP in, TCP
  out) makes it difficult to correlate incoming commands with
  outgoing responses, complicating network forensics.

#### Detection Challenges

The ICMP/TCP C2 mechanism presents significant detection challenges:

- **Volume Analysis Limitations:** ICMP is frequently used for
  legitimate purposes, making volume-based detection unreliable
  without baseline understanding of normal ICMP patterns.

- **Payload Encryption:** The encrypted nature of tasking commands
  prevents signature-based detection of malicious ICMP packets.

- **Dynamic Ports:** The use of varying high-ephemeral ports for
  TCP responses makes connection tracking difficult without
  comprehensive network visibility.

- **Protocol Legitimacy:** Both ICMP and high-port TCP connections
  are legitimate network behaviours, requiring behavioural analysis
  to identify anomalies.

This dual-protocol C2 mechanism demonstrates sophisticated
understanding of network protocols and operational security. The
technique represents an evolution in network device implant
communication methods, moving beyond simple HTTP/HTTPS-based C2 to
leverage lower-layer protocols for increased stealth and resilience.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Command & Control |
| Surface | Routers, Switches |
| ATT&CK | [`T1095`](https://attack.mitre.org/techniques/T1095) Non-Application Layer Protocol<br>[`T1571`](https://attack.mitre.org/techniques/T1571) Non-Standard Port<br>[`T1573.001`](https://attack.mitre.org/techniques/T1573/001) Encrypted Channel: Symmetric Cryptography<br>[`T1573.002`](https://attack.mitre.org/techniques/T1573/002) Encrypted Channel: Asymmetric Cryptography<br>[`T1480.001`](https://attack.mitre.org/techniques/T1480/001) Execution Guardrails: Environmental Keying |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Network configurations where ICMP traffic is permitted to reach
Cisco ASA LAN interfaces, particularly through established VPN
tunnels [1]. In observed operations, ICMP tasking is not sent to the
WAN interface but instead tunnelled through an established VPN
session to a LAN interface. The VPN connection allows actor-
controlled systems within the local network to send ICMP Echo
Requests that bypass traditional WAN-focused network monitoring.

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
        kc6(["Persistence<br>RayInitiator GRUB bootkit<br>persistence on Cisco ASA"])
        kc7(["Defense Evasion<br>AAA bypass for<br>unauthorized access on<br>network devices"])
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
    class kc8 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc8 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6,kc7 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach<br>Lose Capabilities<br>Reputational Damages<br>National Security | Non-public information has been accessed from the outside, and successfully extracted.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>The vector execution will expose or destroy such sufficient critical information infrastructure that the country will have to intervene due to loss to key national or international functions. |
| Leverage | Infrastructure Compromise<br>Information Disclosure<br>Spoofing | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Command & Control | Techniques that allow attackers to communicate with controlled systems within a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Routers | Network routers |
| Switches | Network switches |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1480.001`](https://attack.mitre.org/techniques/T1480/001) | Execution Guardrails: Environmental Keying | Stealth | *No rule* | Adversaries may environmentally key payloads or other features of malware to evade defenses and constraint execution to a specific target environment. |
| [`T1095`](https://attack.mitre.org/techniques/T1095) | Non-Application Layer Protocol | Command and Control | *No rule* | Adversaries may use an OSI non-application layer protocol for communication between host and C2 server or among infected hosts within a network. |
| [`T1571`](https://attack.mitre.org/techniques/T1571) | Non-Standard Port | Command and Control | *No rule* | Adversaries may communicate using a protocol and port pairing that are typically not associated (for example, HTTPS over port 8088 or port 587 as opposed to the traditional port 443). |
| [`T1573.001`](https://attack.mitre.org/techniques/T1573/001) | Encrypted Channel: Symmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |
| [`T1573.002`](https://attack.mitre.org/techniques/T1573/002) | Encrypted Channel: Asymmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of ICMP tasking with TCP response on network devices
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Persistence"]
        thr5{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
    end
    subgraph lane2["Defense Evasion"]
        thr4{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
    end
    subgraph lane3["Command & Control"]
        thr1{{"ICMP tasking with TCP<br>response on network<br>devices"}}
        thr2{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr3{{"WebVPN authentication<br>abuse for C2 on Cisco ASA"}}
    end
    thr1 -.->|"enabled"| thr2
    thr3 -.->|"enabled"| thr2
    thr4 -.->|"enabled"| thr2
    thr5 -->|"precedes"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `enabled` | [LINE VIPER shellcode loader on Cisco ASA](line-viper-shellcode-loader-on-cisco-asa.md) | support | This ICMP-based C2 channel is enabled by the LINE VIPER implant resident in lina. LINE VIPER monitors for specially crafted ICMP Echo Requests containing encrypted tasking and responds over raw TCP connections on high-ephemeral ports, providing a secondary C2 channel independent of WebVPN access [1]. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of ICMP tasking with TCP response on network devices
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"ICMP tasking with TCP<br>response on network<br>devices"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect LINE VIPER ICMP<br>Covert Channel on Network<br>Devices"])
    end
    subgraph lane3["Signals"]
        sig1(("Anomalous ICMP Traffic to<br>Cisco ASA LAN Interface<br>via VPN"))
        sig2(("Unexpected Outbound Raw<br>TCP from Cisco ASA on High<br>Ephemeral Ports"))
    end
    thr1 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1 threat
    class obj1 objective
    class sig1,sig2 signal
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect LINE VIPER ICMP Covert Channel on Network Devices](../objectives/detect-line-viper-icmp-covert-channel-on-network-devices.md) | Downstream |
| Signal | [Anomalous ICMP Traffic to Cisco ASA LAN Interface via VPN](../objectives/detect-line-viper-icmp-covert-channel-on-network-devices.md#anomalous-icmp-traffic-to-cisco-asa-lan-interface-via-vpn) | Downstream |
| Signal | [Unexpected Outbound Raw TCP from Cisco ASA on High Ephemeral Ports](../objectives/detect-line-viper-icmp-covert-channel-on-network-devices.md#unexpected-outbound-raw-tcp-from-cisco-asa-on-high-ephemeral-ports) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2a5faf22-c526-4d49-81b9-6a7b895de58b` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
