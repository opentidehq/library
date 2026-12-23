[Catalogue](../README.md) / [Threat vectors](README.md)

# LINE VIPER shellcode loader on Cisco ASA

*Threat vector · `threat::1.0` · version 1 · modified 2026-06-18 · TLP:CLEAR*

LINE VIPER is a sophisticated user-mode shellcode loader with
associated modules that targets Cisco ASA (Adaptive Security
Appliance) devices. It represents a significant advancement over
previous malware families LINE DANCER and LINE RUNNER [1].

The analysed versions target Cisco ASA devices running firmware
versions 9.12(4)67 and 9.14(4)24, which at the time of
investigation were fully patched. LINE VIPER is loaded into memory
by the RayInitiator bootkit from a WebVPN client authentication
request containing a partial PKCS7 certificate followed by
shellcode [1].

#### Tasking Methods

LINE VIPER can be tasked via two distinct methods [1]:

1. **WebVPN Client Authentication Sessions over HTTPS:** The
   primary tasking method leverages the WebVPN authentication
   mechanism. Tasking payloads are delivered through specially
   crafted HTTPS requests to the WebVPN endpoint.

2. **ICMP with Responses over Raw TCP:** An alternative method
   receives tasking via ICMP packets and responds over raw TCP
   connections using high-ephemeral ports.

#### Security Mechanisms

LINE VIPER employs multiple security mechanisms to protect its
operations [1]:

- **Victim-Specific Tokens:** Utilises victim-specific tokens for
  authentication, a method previously observed in LINE DANCER and
  LINE RUNNER. Tasking payloads are checked for multiple
  victim-specific tokens before execution.

- **Per-Victim RSA Keys:** Uses per-victim RSA public keys to
  perform symmetric key exchange for securing tasking and
  exfiltration via the WebVPN client authentication method.

- **Environmental Keying:** Implements execution guardrails by
  validating environmental conditions before running tasked
  payloads.

#### Capabilities

LINE VIPER provides extensive capabilities for post-compromise
operations [1]:

- **CLI Command Execution:** Ability to execute arbitrary CLI
  commands on the compromised device, enabling full control over
  device configuration and operation.

- **Packet Capture:** Performs network packet captures and has been
  observed collecting protocols with plaintext credentials,
  supporting credential harvesting operations.

- **AAA Bypass:** Bypasses Authentication, Authorization, and
  Accounting (AAA) mechanisms for actor-controlled devices,
  allowing unauthorised access without generating authentication
  logs.

- **Syslog Suppression:** Suppresses specific syslog messages to
  hide malware behaviour and evade detection by security monitoring
  systems.

- **CLI Command Harvesting:** Harvests and monitors user CLI
  commands executed on the device, enabling intelligence gathering
  on administrator activities.

- **Delayed Reboot:** Forces a delayed reboot of the device,
  potentially serving as an anti-forensic capability or to clean up
  traces of malicious activity.

#### Defense Evasion

LINE VIPER implements multiple defence evasion techniques [1]:

- **System Integrity Check Patching:** Patches system integrity
  checks and returns results as if the device was not compromised,
  defeating built-in security validation mechanisms.

- **Heap Integrity Verification Disabling:** Disables heap
  integrity verification functionality to prevent detection of
  memory manipulation.

- **Immediate Reboot Capability:** Implements an anti-forensic
  capability to immediately reboot the device when certain CLI
  commands are executed, potentially destroying volatile evidence.

The combination of advanced persistence, multiple C2 channels,
encryption, and extensive defence evasion makes LINE VIPER a highly
sophisticated threat to network infrastructure.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Substantial incident |
| Kill chain | Command & Control |
| Surface | Routers, Switches, VPN |
| ATT&CK | [`T1059.008`](https://attack.mitre.org/techniques/T1059/008) Command and Scripting Interpreter: Network Device CLI<br>[`T1014`](https://attack.mitre.org/techniques/T1014) Rootkit<br>[`T1562.001`](https://attack.mitre.org/techniques/T1562/001) Impair Defenses: Disable or Modify Tools<br>[`T1562`](https://attack.mitre.org/techniques/T1562) Impair Defenses<br>[`T1202`](https://attack.mitre.org/techniques/T1202) Indirect Command Execution<br>[`T1040`](https://attack.mitre.org/techniques/T1040) Network Sniffing<br>[`T1480.001`](https://attack.mitre.org/techniques/T1480/001) Execution Guardrails: Environmental Keying |
| Detection coverage | 2 objectives, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Compromised Cisco ASA devices running firmware versions 9.12(4)67
and 9.14(4)24, which were fully patched at time of discovery [1].
Requires prior deployment of RayInitiator bootkit which installs
hooks into lina binary to intercept WebVPN XML form element
processing. The WebVPN traffic handling codebase in lina processes
XML data that can be weaponised to load shellcode when specific form
elements are encountered.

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
| Leverage | Infrastructure Compromise<br>Information Disclosure<br>Dwelling<br>Tampering<br>Repudiation | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Command & Control | Techniques that allow attackers to communicate with controlled systems within a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Routers | Network routers |
| Switches | Network switches |
| VPN | Virtual Private Network solutions and tunnelling protocols |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059.008`](https://attack.mitre.org/techniques/T1059/008) | Command and Scripting Interpreter: Network Device CLI | Execution | *No rule* | Adversaries may abuse scripting or built-in command line interpreters (CLI) on network devices to execute malicious command and payloads. |
| [`T1014`](https://attack.mitre.org/techniques/T1014) | Rootkit | Stealth | *No rule* | Adversaries may use rootkits to hide the presence of programs, files, network connections, services, drivers, and other system components. |
| [`T1202`](https://attack.mitre.org/techniques/T1202) | Indirect Command Execution | Stealth | *No rule* | Adversaries may abuse utilities that allow for command execution to bypass security restrictions that limit the use of command-line interpreters. |
| [`T1480.001`](https://attack.mitre.org/techniques/T1480/001) | Execution Guardrails: Environmental Keying | Stealth | *No rule* | Adversaries may environmentally key payloads or other features of malware to evade defenses and constraint execution to a specific target environment. |
| [`T1040`](https://attack.mitre.org/techniques/T1040) | Network Sniffing | Credential Access, Discovery | *No rule* | Adversaries may passively sniff network traffic to capture information about an environment, including authentication material passed over the network. |
| [`T1562`](https://attack.mitre.org/techniques/T1562) | Impair Defenses | Defense Evasion | *No rule* | Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms. |
| [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) | Impair Defenses: Disable or Modify Tools | Defense Evasion | *No rule* | Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of LINE VIPER shellcode loader on Cisco ASA
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Persistence"]
        thr4{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
    end
    subgraph lane2["Defense Evasion"]
        thr2{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
    end
    subgraph lane3["Command & Control"]
        thr1{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr3{{"ICMP tasking with TCP<br>response on network<br>devices"}}
        thr5{{"WebVPN authentication<br>abuse for C2 on Cisco ASA"}}
    end
    thr2 -.->|"enabled"| thr1
    thr3 -.->|"enabled"| thr1
    thr4 -->|"precedes"| thr1
    thr5 -.->|"enabled"| thr1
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
| `succeeds` | [RayInitiator GRUB bootkit persistence on Cisco ASA](rayinitiator-grub-bootkit-persistence-on-cisco-asa.md) | sequence | LINE VIPER is deployed by the RayInitiator bootkit, which installs a handler in the lina binary (Stage 3) that triggers shellcode loading from a crafted WebVPN client authentication request containing a partial PKCS7 certificate [1]. |
| `enabling` | [WebVPN authentication abuse for C2 on Cisco ASA](webvpn-authentication-abuse-for-c2-on-cisco-asa.md) | support | LINE VIPER hooks WebVPN XML form element processing in lina, enabling the WebVPN authentication channel to serve as a covert C2 mechanism. The implant intercepts and processes specially crafted authentication requests embedding tasking data [1]. |
| `enabling` | [ICMP tasking with TCP response on network devices](icmp-tasking-with-tcp-response-on-network-devices.md) | support | LINE VIPER implements a secondary C2 channel that receives tasking via crafted ICMP packets and responds over raw TCP connections using high-ephemeral ports, providing operational resilience independent of WebVPN access [1]. |
| `enabling` | [AAA bypass for unauthorized access on network devices](aaa-bypass-for-unauthorized-access-on-network-devices.md) | support | LINE VIPER's memory-resident hooks in lina intercept AAA processing logic at runtime, enabling actor-controlled devices to bypass authentication and accounting without generating audit logs [1]. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of LINE VIPER shellcode loader on Cisco ASA
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr2{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
        thr3{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
        thr4{{"WebVPN authentication<br>abuse for C2 on Cisco ASA"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect LINE VIPER Defence<br>Evasion on Cisco ASA"])
        obj2(["Detect LINE VIPER WebVPN<br>Command and Control on<br>Cisco ASA"])
    end
    subgraph lane3["Signals"]
        sig1(("Cisco ASA Authentication<br>Log Gap for Established<br>Network Connections"))
        sig2(("Anomalous Reduction in<br>Cisco ASA Syslog Message<br>Volume"))
        sig3(("Cisco ASA System Integrity<br>Check Result Inconsistency"))
        sig4(("Malformed PKCS7<br>Certificate in WebVPN<br>Authentication Request"))
        sig5(("Anomalous XML Payload in<br>WebVPN Authentication Form<br>Elements"))
        sig6(("Non-Standard Content in<br>Cisco ASA WebVPN<br>Authentication Response"))
    end
    thr2 --> obj1
    thr1 --> obj1
    thr3 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    thr4 --> obj2
    thr1 --> obj2
    obj2 --> sig4
    obj2 --> sig5
    obj2 --> sig6
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class obj1,obj2 objective
    class sig1,sig2,sig3,sig4,sig5,sig6 signal
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect LINE VIPER Defence Evasion on Cisco ASA](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md) | Downstream |
| Objective | [Detect LINE VIPER WebVPN Command and Control on Cisco ASA](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md) | Downstream |
| Signal | [Anomalous Reduction in Cisco ASA Syslog Message Volume](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#anomalous-reduction-in-cisco-asa-syslog-message-volume) | Downstream |
| Signal | [Anomalous XML Payload in WebVPN Authentication Form Elements](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#anomalous-xml-payload-in-webvpn-authentication-form-elements) | Downstream |
| Signal | [Cisco ASA Authentication Log Gap for Established Network Connections](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-authentication-log-gap-for-established-network-connections) | Downstream |
| Signal | [Cisco ASA System Integrity Check Result Inconsistency](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-system-integrity-check-result-inconsistency) | Downstream |
| Signal | [Malformed PKCS7 Certificate in WebVPN Authentication Request](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#malformed-pkcs7-certificate-in-webvpn-authentication-request) | Downstream |
| Signal | [Non-Standard Content in Cisco ASA WebVPN Authentication Response](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#non-standard-content-in-cisco-asa-webvpn-authentication-response) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b6175f16-2b61-4116-bd97-de54b02b197e` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
