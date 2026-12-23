[Catalogue](../README.md) / [Threat vectors](README.md)

# DNS over HTTPS tunneling exfiltrates data or communicates to C&C server

*Threat vector · `threat::1.0` · version 2 · modified 2025-05-08 · TLP:CLEAR*

DNS over HTTPS (DoH) tunneling is a technique used by threat actors
to exfiltrate data or communicate to a Command and Control (C&C)
server. The data exchange and transfer between the victim and the
attacker's server can include - data exfiltration (stolen data) as
confidential documents or files, PIIs, financial data or intellectual
property. The data flow can be also an administrative traffic like
covert C&C communication, for example - chat or messaging traffic,
file (malicious payload) transfers, system control, manipulation
instructions and other possible signaling or instructions transfer.

DoH is a protocol that encrypts DNS requests and responses, making
it more difficult for third parties to intercept and manipulate DNS
traffic. However, threat actors have found a way to exploit this
protocol for malicious purposes ref [1].      

In a DoH tunneling attack, the threat actor uses the DoH protocol
to encapsulate malicious data, such as stolen credentials, sensitive
information, or malware, within DNS requests. The encrypted DNS requests
are then sent to a C&C server, which can be hosted on a compromised domain
or a domain controlled by the threat actor ref [2].    

A threat actor can use some of the following initial access techniques
or methods to perform DNS over HTTPS tunneling:   

- Compromises a device: Gains access to a victim's device, either through
phishing, exploiting vulnerabilities, or using malware.
- Installs malware: Installs malware on the compromised device, which can
be designed to collect sensitive information, such as login credentials
or personal data.
- Configures DoH: Configures the device to use DoH, either by modifying
the device's DNS settings or by installing a malicious DoH client.
- Encapsulates data: Encapsulates the stolen data within DNS requests,
using techniques such as:
- Data encoding: Encoding the data using techniques like Base64 or
hexadecimal encoding.
- Data fragmentation: Breaking the data into smaller fragments and
sending them across multiple DNS requests.
- Sends DNS requests: Sends the encrypted DNS requests to the C&C
server, which can be hosted on a compromised domain or a domain
controlled by the threat actor.
- Exfiltrates data: The C&C server receives the DNS requests, extracts
the encapsulated data, and stores or forwards it to the threat actor.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Significant incident |
| Kill chain | Exfiltration |
| Surface | Windows, Routers, Remote Access, Customer Support, Web Servers |
| Actors | [Enterprise] APT3, APT3 |
| ATT&CK | [`T1572`](https://attack.mitre.org/techniques/T1572) Protocol Tunneling<br>[`T1036`](https://attack.mitre.org/techniques/T1036) Masquerading<br>[`T1041`](https://attack.mitre.org/techniques/T1041) Exfiltration Over C2 Channel<br>[`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application<br>[`T1566`](https://attack.mitre.org/techniques/T1566) Phishing |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor can use DNS over HTTPS tunneling technique
to hide traffic and activities.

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
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>BRICKSTORM file manager<br>exposes end-user's HTTP<br>APIs and UI"])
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
    class kc10 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Impairement<br>Identity Theft<br>Data Breach<br>Operating costs<br>Reputational Damages | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Dwelling<br>Infrastructure Compromise<br>Tampering | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Exfiltration | Techniques that result or aid in an attacker removing data from a target network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Routers | Network routers |
| Remote Access | Remote access solutions (non-VPN) |
| Customer Support | Customer support and helpdesk platforms |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT3](https://attack.mitre.org/groups/G0022)<br>*also Gothic Panda, Pirpi, UPS Team, Buckeye and 2 more* | `att&ck::G0022` | att&ck | [APT3](https://attack.mitre.org/groups/G0022) is a China-based threat group that researchers have attributed to China's Ministry of State Security. |
| APT3 | `misp::d144c83e-2302-4947-9e24-856fbf7949ae` | misp | Symantec described UPS in 2016 report as: 'Buckeye (also known as APT3, Gothic Panda, UPS Team, and TG-0110) is a cyberespionage group that is believed to have been operating for well over half a decade. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1566`](https://attack.mitre.org/techniques/T1566) | Phishing | Initial Access | *No rule* | Adversaries may send phishing messages to gain access to victim systems. |
| [`T1036`](https://attack.mitre.org/techniques/T1036) | Masquerading | Stealth | *No rule* | Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. |
| [`T1572`](https://attack.mitre.org/techniques/T1572) | Protocol Tunneling | Command and Control | *No rule* | Adversaries may tunnel network communications to and from a victim system within a separate protocol to avoid detection/network filtering and/or enable access to otherwise unreachable systems. |
| [`T1041`](https://attack.mitre.org/techniques/T1041) | Exfiltration Over C2 Channel | Exfiltration | *No rule* | Adversaries may steal data by exfiltrating it over an existing command and control channel. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of DNS over HTTPS tunneling exfiltrates data or communicates to C&C server
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Discovery"]
        thr2{{"BRICKSTORM file manager<br>exposes end-user's HTTP<br>APIs and UI"}}
    end
    subgraph lane2["Exfiltration"]
        thr1{{"DNS over HTTPS tunneling<br>exfiltrates data or<br>communicates to C&C server"}}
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
| Public | 1 | [https://www.approach-cyber.com/blog-article/doh-cybersecurity-risk-in-enterprise/](https://www.approach-cyber.com/blog-article/doh-cybersecurity-risk-in-enterprise/) |
| Public | 2 | [https://quointelligence.eu/2021/02/dns-over-https-doh](https://quointelligence.eu/2021/02/dns-over-https-doh) |
| Public | 3 | [https://medium.com/@0xHossam/evading-detection-and-stealthy-data-exfiltration-with-dns-over-https-doh-ee134b5766d4](https://medium.com/@0xHossam/evading-detection-and-stealthy-data-exfiltration-with-dns-over-https-doh-ee134b5766d4) |
| Public | 4 | [https://medium.com/@scottbolen/mitre-attunes-spotlight-on-unc5221-decoding-chinas-apt-with-recent-attack-findings-2c3e7781c73b](https://medium.com/@scottbolen/mitre-attunes-spotlight-on-unc5221-decoding-chinas-apt-with-recent-attack-findings-2c3e7781c73b) |
| Public | 5 | [https://www.zdnet.com/article/dns-over-https-causes-more-problems-than-it-solves-experts-say](https://www.zdnet.com/article/dns-over-https-causes-more-problems-than-it-solves-experts-say) |
| Public | 6 | [https://www.csoonline.com/article/570867/understanding-doh-challenges-a-necessary-step-in-improving-network-privacy-and-security.html](https://www.csoonline.com/article/570867/understanding-doh-challenges-a-necessary-step-in-improving-network-privacy-and-security.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `901dd804-00cc-4034-85aa-3d10e257c16c` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2025-04-22` |
| Modified | `2025-05-08` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
