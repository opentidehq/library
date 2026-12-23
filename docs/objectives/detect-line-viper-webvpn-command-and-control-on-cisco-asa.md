[Catalogue](../README.md) / [Detection objectives](README.md)

# Detect LINE VIPER WebVPN Command and Control on Cisco ASA

*Detection objective · `objective::1.0` · version 1 · modified 2026-06-18 · TLP:CLEAR*

This detection objective targets the WebVPN-based command and control
channel used by the LINE VIPER implant on compromised Cisco ASA
devices. LINE VIPER abuses legitimate WebVPN client authentication
endpoints to deliver tasking payloads and receive exfiltrated data,
blending malicious traffic with expected VPN authentication flows.

The initial LINE VIPER shellcode delivery also exploits this same
WebVPN authentication mechanism: a crafted authentication request
embedding a partial PKCS7 certificate followed by shellcode triggers
the handler installed by the RayInitiator bootkit in the lina binary.

Detection is particularly challenging because the C2 channel uses
standard HTTPS on port 443 with valid WebVPN endpoint paths and
plausible XML request structures. Detection requires deep inspection
of WebVPN authentication traffic patterns, certificate artefact
analysis, and behavioural anomaly detection on the ASA device.

Detection investment is Major given the requirement for HTTPS
inspection capabilities, Cisco ASA syslog telemetry at the required
fidelity, and the need for network forensics tooling to analyse
encrypted traffic patterns against baseline WebVPN behaviour.

| Property | Value |
| --- | --- |
| Priority | Critical |
| Type | Threat |
| Composition | Combined |
| Investment | Major |
| Threats addressed | [WebVPN authentication abuse for C2 on Cisco ASA](../threats/webvpn-authentication-abuse-for-c2-on-cisco-asa.md)<br>[LINE VIPER shellcode loader on Cisco ASA](../threats/line-viper-shellcode-loader-on-cisco-asa.md) |
| Signals | 3 signals |
| Detection rules | 0 rules |
| ATT&CK | [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols<br>[`T1573.001`](https://attack.mitre.org/techniques/T1573/001) Encrypted Channel: Symmetric Cryptography<br>[`T1573.002`](https://attack.mitre.org/techniques/T1573/002) Encrypted Channel: Asymmetric Cryptography<br>[`T1090`](https://attack.mitre.org/techniques/T1090) Proxy<br>[`T1542.003`](https://attack.mitre.org/techniques/T1542/003) Pre-OS Boot: Bootkit<br>[`T1601.001`](https://attack.mitre.org/techniques/T1601/001) Modify System Image: Patch System Image |

> [!WARNING]
> 3 of 3 signals have no implementing rule yet: *Malformed PKCS7 Certificate in WebVPN Authentication Request*, *Anomalous XML Payload in WebVPN Authentication Form Elements*, *Non-Standard Content in Cisco ASA WebVPN Authentication Response*.

**On this page:** [Composition](#composition) · [Threats addressed](#threats-addressed) · [Signals](#signals) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Composition

**Combined**: All signals triggered for any entity can be grouped in a single signal. This may be extremely useful to identify pan-environment compromises.

Detection strategy combines network-based inspection of WebVPN
authentication requests with host-based behavioural anomalies
observable via Cisco ASA syslog telemetry.

Primary approach focuses on three complementary angles:

1. **Certificate Artefact Detection**: WebVPN authentication
   requests from LINE VIPER include a partial PKCS7 certificate
   followed by shellcode. Network inspection should identify
   authentication requests where the certificate field is
   malformed, truncated, or does not constitute a valid X.509
   certificate chain. The presence of executable-like byte
   sequences following the certificate boundary is a strong
   indicator.

2. **XML Payload Anomaly Detection**: Tasking requests embed
   operator commands within device-type or related XML form
   elements. Baseline WebVPN authentication traffic carries
   short, predictable values in these fields. Statistically
   anomalous field lengths, encoding patterns, or encrypted
   blobs in these positions warrant investigation.

3. **Response Pattern Analysis**: LINE VIPER responses to WebVPN
   C2 queries return data embedded in the `message` XML element,
   which is atypical for legitimate authentication denials or
   success responses. Detection of non-standard content in WebVPN
   XML response message elements from the ASA device provides
   high-fidelity signal.

Signals should be correlated per source IP and per device to
distinguish individual attacker sessions from background noise.
Correlation with ICMP/TCP anomalies (see companion DOM) increases
confidence.

## Threats addressed

| Threat vector | Criticality | Kill chain |
| --- | --- | --- |
| [WebVPN authentication abuse for C2 on Cisco ASA](../threats/webvpn-authentication-abuse-for-c2-on-cisco-asa.md) | High | Command & Control |
| [LINE VIPER shellcode loader on Cisco ASA](../threats/line-viper-shellcode-loader-on-cisco-asa.md) | Severe | Command & Control |

## Signals

| Signal | Severity | Methodology | Effort | Rules | Platforms and status |
| --- | --- | --- | --- | --- | --- |
| [Malformed PKCS7 Certificate in WebVPN Authentication Request](#malformed-pkcs7-certificate-in-webvpn-authentication-request) | Critical | Pattern Matching | 7 | *None yet* | - |
| [Anomalous XML Payload in WebVPN Authentication Form Elements](#anomalous-xml-payload-in-webvpn-authentication-form-elements) | High | Anomaly | 6 | *None yet* | - |
| [Non-Standard Content in Cisco ASA WebVPN Authentication Response](#non-standard-content-in-cisco-asa-webvpn-authentication-response) | High | Anomaly | 7 | *None yet* | - |

### Malformed PKCS7 Certificate in WebVPN Authentication Request

Detects WebVPN client authentication requests to a Cisco ASA
device where the certificate field contains a malformed or
partial PKCS7 structure, consistent with the LINE VIPER initial
shellcode delivery mechanism [1].

LINE VIPER is loaded via a crafted authentication request that
embeds a partial PKCS7 certificate immediately followed by
shellcode. A valid PKCS7/CMS structure has well-defined ASN.1
DER boundaries; a partial or truncated structure followed by
non-DER bytes is structurally invalid.

Detection approach:
- Monitor HTTPS POST requests to Cisco ASA WebVPN endpoints
  (typically `/+webvpn+/index.html`, `/CACHE/`, or equivalent
  authentication paths)
- Inspect the body for `config-auth` XML elements containing
  certificate data in forms fields
- Flag certificate fields that begin with a valid PKCS7/CMS
  DER header (0x30 0x82 or 0x30 0x80) but are truncated or
  followed by non-DER byte sequences
- Alert on WebVPN auth requests where certificate payload size
  is anomalously large (shellcode appended after partial cert)

This signal requires TLS inspection or out-of-band network
visibility (e.g., mirrored traffic, firewall deep inspection).

- **Data:** Partial. - HTTPS/TLS inspection or mirrored network traffic to Cisco ASA WebVPN interface - Network-level packet capture or inline inspection capability with certificate field parsing - Firewall or proxy logs with request body inspection enabled Preferred log sources: - NGFW/IDS with SSL inspection (Cisco FTD, Palo Alto, etc.) - Network TAP or SPAN port capture feeding Suricata/Zeek - Cisco ASA firewall logs with extended logging enabled
- **Entities:** IP Address, URL, Certificate, Network Connection
- **Implemented by:** *no rule yet*
- **UUID:** `22e8fb52-d101-4d67-90b7-6e697c2dbb2d`

### Anomalous XML Payload in WebVPN Authentication Form Elements

Detects WebVPN authentication requests where standard XML form
elements carry anomalously large, encoded, or encrypted payloads
inconsistent with legitimate VPN client authentication [1].

LINE VIPER embeds operator tasking data within device-type or
similar XML form fields of the WebVPN authentication request.
Legitimate WebVPN clients send short, predictable values in
these fields (e.g., device type strings of 5-30 characters).
Attacker-controlled requests embed base64-encoded or encrypted
blobs of significantly larger size.

Detection criteria:
- WebVPN XML `config-auth` requests where `device-type`,
  `platform`, or `opaque` elements exceed a defined size
  threshold (e.g., >512 bytes) or contain high-entropy content
- Requests with `aggregate-auth-version="2"` header but
  device-type field values that do not match known VPN client
  vendor strings
- Repeated WebVPN authentication attempts from the same source
  IP with varying large payloads in form fields (C2 tasking
  sessions)
- Authentication requests with Content-Type set to
  `application/x-www-form-urlencoded` but body conforming to
  XML rather than URL-encoded format

Baseline of legitimate WebVPN authentication traffic is required
to tune thresholds and reduce false positives from non-standard
VPN clients.

- **Data:** Partial. - HTTPS inspection with WebVPN request body parsing - Cisco ASA WebVPN authentication logs (syslog facility) - Baseline of legitimate WebVPN authentication traffic patterns - Ability to inspect XML body content of HTTPS POST requests Preferred log sources: - Cisco ASA syslog (authentication events, WebVPN session logs) - NGFW with application layer inspection for WebVPN traffic - Zeek HTTP/TLS logs with body extraction enabled - Intrusion Detection System with custom WebVPN signatures
- **Entities:** IP Address, URL, Network Connection, Authentication
- **Implemented by:** *no rule yet*
- **UUID:** `cff09577-eb0b-4ac9-9393-789dbe439b56`

### Non-Standard Content in Cisco ASA WebVPN Authentication Response

Detects Cisco ASA WebVPN authentication responses that embed
data in the XML `message` element in a manner inconsistent with
legitimate authentication outcomes [1].

LINE VIPER exfiltrates task results by returning them embedded
within the `message` element of the WebVPN XML authentication
response. Legitimate ASA authentication responses contain
human-readable error or status strings in this field (e.g.,
"Authentication failed", "Please enter credentials"). Attacker-
controlled responses will contain base64-encoded or encrypted
data blobs.

Detection criteria:
- WebVPN authentication responses (HTTP 200 OK) where the
  `message` XML element contains high-entropy, non-printable,
  or base64-like content
- Response `message` field length significantly exceeding
  baseline for authentication status messages (>200 bytes
  without expected authentication UI text)
- Responses including standard security headers
  (X-Frame-Options, Strict-Transport-Security) alongside an
  anomalous `message` element — legitimate denials typically
  include only basic HTML error pages
- Asymmetric session patterns: multiple auth requests from the
  same IP that generate non-standard XML responses rather than
  standard redirect or HTML authentication pages

Requires visibility into outbound ASA HTTPS responses, achievable
via inline inspection or traffic mirroring.

- **Data:** Not Available. - Outbound HTTPS response inspection for Cisco ASA WebVPN traffic (requires TLS inspection or traffic mirroring) - Ability to parse and analyse XML response bodies from ASA - Baseline corpus of legitimate ASA WebVPN response patterns Preferred log sources: - Network TAP/SPAN with inline TLS inspection - NGFW with SSL decryption and response body inspection - Zeek SSL/TLS logs with response body extraction
- **Entities:** IP Address, Network Connection, URL, Hostname
- **Implemented by:** *no rule yet*
- **UUID:** `cef505da-e628-469b-ad75-1a19091d31a6`

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1542.003`](https://attack.mitre.org/techniques/T1542/003) | Pre-OS Boot: Bootkit | Persistence, Stealth | *No rule* | Adversaries may use bootkits to persist on systems. |
| [`T1601.001`](https://attack.mitre.org/techniques/T1601/001) | Modify System Image: Patch System Image | Defense Impairment | *No rule* | Adversaries may modify the operating system of a network device to introduce new capabilities or weaken existing defenses. |
| [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) | Application Layer Protocol: Web Protocols | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. |
| [`T1090`](https://attack.mitre.org/techniques/T1090) | Proxy | Command and Control | *No rule* | Adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. |
| [`T1573.001`](https://attack.mitre.org/techniques/T1573/001) | Encrypted Channel: Symmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |
| [`T1573.002`](https://attack.mitre.org/techniques/T1573/002) | Encrypted Channel: Asymmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Detect LINE VIPER WebVPN Command and Control on Cisco ASA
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
    class obj1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Threat | [LINE VIPER shellcode loader on Cisco ASA](../threats/line-viper-shellcode-loader-on-cisco-asa.md) | Upstream |
| Threat | [WebVPN authentication abuse for C2 on Cisco ASA](../threats/webvpn-authentication-abuse-for-c2-on-cisco-asa.md) | Upstream |
| Signal | [Anomalous XML Payload in WebVPN Authentication Form Elements](detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#anomalous-xml-payload-in-webvpn-authentication-form-elements) | Downstream |
| Signal | [Malformed PKCS7 Certificate in WebVPN Authentication Request](detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#malformed-pkcs7-certificate-in-webvpn-authentication-request) | Downstream |
| Signal | [Non-Standard Content in Cisco ASA WebVPN Authentication Response](detect-line-viper-webvpn-command-and-control-on-cisco-asa.md#non-standard-content-in-cisco-asa-webvpn-authentication-response) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `8546b0d8-c9e1-4a51-bf64-2b93c4159ebf` |
| Schema | `objective::1.0` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
