[Catalogue](../README.md) / [Threat vectors](README.md)

# WebVPN authentication abuse for C2 on Cisco ASA

*Threat vector · `threat::1.0` · version 1 · modified 2026-06-18 · TLP:CLEAR*

LINE VIPER implements a sophisticated command and control mechanism
that abuses legitimate WebVPN client authentication functionality on
Cisco ASA devices [1]. This technique allows attackers to task the
malware and exfiltrate data while blending with normal VPN
authentication traffic.

#### Deployment Mechanism

LINE VIPER is initially loaded into memory through a specially
crafted WebVPN client authentication request. The request contains
a partial PKCS7 certificate followed by shellcode, which is
processed by a handler installed in the lina binary by the
RayInitiator bootkit [1].

#### Communication Protocol

The WebVPN-based C2 channel uses HTTPS to communicate with the
compromised device. The protocol leverages standard WebVPN
authentication endpoints, making malicious traffic difficult to
distinguish from legitimate VPN authentication attempts [1].

**Request Structure:** Tasking commands are delivered through HTTP
POST requests to the WebVPN endpoint with carefully crafted XML
payloads. The requests include standard WebVPN headers such as
X-Transcend-Version, X-Aggregate-Auth, and Content-Type set to
application/x-www-form-urlencoded [1].

Example request format includes:
- XML version declaration
- config-auth element with client="vpn" and type="init"
- aggregate-auth-version="2"
- version, device-id, and platform information
- mac-address-list elements
- opaque section containing tunnel-group and authentication details

The tasking data is embedded within device-type or similar fields
in the XML structure [1].

**Response Structure:** Actor tasking responses return HTTP 200 OK
status with XML content. The response includes standard security
headers (X-Frame-Options, Strict-Transport-Security,
X-Content-Type-Options, X-XSS-Protection, Content-Security-Policy)
and the tasking response data embedded in the message element of
the XML [1].

#### Encryption and Authentication

LINE VIPER implements multiple layers of cryptographic protection
for its C2 communications [1]:

- **Per-Victim RSA Keys:** Each compromised device uses a unique
  RSA public key for asymmetric cryptography. This key is used to
  perform symmetric key exchange operations, ensuring that only the
  actor with the corresponding private key can task the device.

- **Per-Request AES Encryption:** Tasking commands are encrypted
  using AES with a unique symmetric key for each request. This
  provides an additional layer of encryption beyond HTTPS and
  prevents replay attacks.

- **Victim-Specific Tokens:** Tasking payloads sent to victim
  devices are validated against multiple victim-specific tokens
  before execution. This environmental keying ensures that captured
  tasking commands cannot be replayed against different devices.

#### Operational Security

The abuse of WebVPN authentication for C2 provides several
operational security benefits to the attacker [1]:

- **Traffic Blending:** C2 traffic appears as legitimate WebVPN
  authentication attempts, making it difficult to identify through
  network monitoring.

- **Encrypted Channel:** HTTPS encryption provides a legitimate
  encrypted channel that network security devices typically allow.

- **No Unusual Ports:** Communication uses standard HTTPS port 443,
  avoiding the need for unusual firewall rules or exceptions.

- **Expected Behaviour:** WebVPN authentication attempts are
  expected traffic for ASA devices, reducing suspicion during
  investigation.

This technique demonstrates sophisticated understanding of Cisco ASA
WebVPN implementation and represents a significant advancement in
C2 channel design for network device implants. The use of
legitimate functionality for malicious purposes makes detection
challenging and requires deep packet inspection or behavioural
analysis beyond standard network monitoring.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Command & Control |
| Surface | Routers, Switches, VPN |
| ATT&CK | [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols<br>[`T1573.001`](https://attack.mitre.org/techniques/T1573/001) Encrypted Channel: Symmetric Cryptography<br>[`T1573.002`](https://attack.mitre.org/techniques/T1573/002) Encrypted Channel: Asymmetric Cryptography<br>[`T1090`](https://attack.mitre.org/techniques/T1090) Proxy |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Cisco ASA devices with WebVPN functionality enabled and accessible
to attacker infrastructure [1]. The WebVPN client authentication
mechanism processes XML data containing device-id, version, and form
elements through a large codebase in lina. This XML processing does
not adequately validate or sanitise crafted authentication requests,
allowing arbitrary data to be embedded in standard authentication
fields like device-type within the XML structure.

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
| Leverage | Spoofing<br>Information Disclosure<br>Infrastructure Compromise | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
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
| [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) | Application Layer Protocol: Web Protocols | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. |
| [`T1090`](https://attack.mitre.org/techniques/T1090) | Proxy | Command and Control | *No rule* | Adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. |
| [`T1573.001`](https://attack.mitre.org/techniques/T1573/001) | Encrypted Channel: Symmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |
| [`T1573.002`](https://attack.mitre.org/techniques/T1573/002) | Encrypted Channel: Asymmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of WebVPN authentication abuse for C2 on Cisco ASA
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Persistence"]
        thr5{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
    end
    subgraph lane2["Defense Evasion"]
        thr4{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
    end
    subgraph lane3["Command & Control"]
        thr1{{"WebVPN authentication<br>abuse for C2 on Cisco ASA"}}
        thr2{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr3{{"ICMP tasking with TCP<br>response on network<br>devices"}}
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
| `enabled` | [LINE VIPER shellcode loader on Cisco ASA](line-viper-shellcode-loader-on-cisco-asa.md) | support | This WebVPN-based C2 channel is enabled by the LINE VIPER implant, which hooks XML form element processing in lina to intercept crafted authentication requests. The initial LINE VIPER shellcode delivery itself also uses this WebVPN channel, embedding a partial PKCS7 certificate followed by shellcode in a crafted authentication request [1]. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of WebVPN authentication abuse for C2 on Cisco ASA
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"WebVPN authentication<br>abuse for C2 on Cisco ASA"}}
        thr2{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect LINE VIPER WebVPN<br>Command and Control on<br>Cisco ASA"])
    end
    subgraph lane3["Signals"]
        sig1(("Malformed PKCS7<br>Certificate in WebVPN<br>Authentication Request"))
        sig2(("Anomalous XML Payload in<br>WebVPN Authentication Form<br>Elements"))
        sig3(("Non-Standard Content in<br>Cisco ASA WebVPN<br>Authentication Response"))
    end
    thr1 --> obj1
    thr2 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class obj1 objective
    class sig1,sig2,sig3 signal
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect LINE VIPER WebVPN Command and Control on Cisco ASA](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md) | Downstream |
| Signal | [Anomalous XML Payload in WebVPN Authentication Form Elements](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#anomalous-xml-payload-in-webvpn-authentication-form-elements) | Downstream |
| Signal | [Malformed PKCS7 Certificate in WebVPN Authentication Request](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#malformed-pkcs7-certificate-in-webvpn-authentication-request) | Downstream |
| Signal | [Non-Standard Content in Cisco ASA WebVPN Authentication Response](../objectives/detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#non-standard-content-in-cisco-asa-webvpn-authentication-response) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `fcc552fb-b4d1-4b47-b366-104ec4d806ef` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
