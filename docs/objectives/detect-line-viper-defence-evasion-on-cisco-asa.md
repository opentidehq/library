[Catalogue](../README.md) / [Detection objectives](README.md)

# Detect LINE VIPER Defence Evasion on Cisco ASA

*Detection objective · `objective::1.0` · version 1 · modified 2026-06-18 · TLP:CLEAR*

This detection objective addresses the defence evasion and anti-
forensic capabilities of the LINE VIPER implant on Cisco ASA devices,
specifically the AAA authentication bypass, syslog message
suppression, and system integrity check manipulation.

LINE VIPER operates as a memory-resident implant within the lina
binary and hooks multiple subsystems to suppress evidence of its
presence and operations. These capabilities collectively reduce the
security telemetry available from a compromised ASA device, making
detection through conventional log analysis unreliable.

Detection must therefore focus on identifying the ABSENCE of expected
telemetry (authentication logs for established connections, expected
syslog messages) as well as inconsistencies in Cisco ASA integrity
check outputs compared to out-of-band verification.

This is a high-investment objective requiring collection of Cisco
ASA syslog at high fidelity, establishment of behavioural baselines,
and integration of out-of-band integrity verification processes.

| Property | Value |
| --- | --- |
| Priority | Critical |
| Type | Threat |
| Composition | Independent |
| Investment | Major |
| Threats addressed | [AAA bypass for unauthorized access on network devices](../threats/aaa-bypass-for-unauthorized-access-on-network-devices.md)<br>[LINE VIPER shellcode loader on Cisco ASA](../threats/line-viper-shellcode-loader-on-cisco-asa.md)<br>[RayInitiator GRUB bootkit persistence on Cisco ASA](../threats/rayinitiator-grub-bootkit-persistence-on-cisco-asa.md) |
| Signals | 3 signals |
| Detection rules | 0 rules |
| ATT&CK | [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) Impair Defenses: Disable or Modify Tools<br>[`T1562`](https://attack.mitre.org/techniques/T1562) Impair Defenses<br>[`T1556`](https://attack.mitre.org/techniques/T1556) Modify Authentication Process<br>[`T1550`](https://attack.mitre.org/techniques/T1550) Use Alternate Authentication Material<br>[`T1014`](https://attack.mitre.org/techniques/T1014) Rootkit<br>[`T1040`](https://attack.mitre.org/techniques/T1040) Network Sniffing |

> [!WARNING]
> 3 of 3 signals have no implementing rule yet: *Cisco ASA Authentication Log Gap for Established Network Connections*, *Anomalous Reduction in Cisco ASA Syslog Message Volume*, *Cisco ASA System Integrity Check Result Inconsistency*.

**On this page:** [Composition](#composition) · [Threats addressed](#threats-addressed) · [Signals](#signals) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Composition

**Independent**: No composition performed, each signal can be treated as independent, unrelated alerts.

The three signals in this objective address distinct defence
evasion mechanisms and can each be deployed independently.
Together they provide complementary coverage:

1. **AAA log gap** targets the authentication bypass by detecting
   the absence of expected authentication records for established
   network connections — a signal that is difficult to suppress
   without removing the connection telemetry entirely.

2. **Syslog suppression** targets the absence of expected ASA
   system messages, using statistical baselining to detect when
   the volume or pattern of syslog output diverges from the
   normal operational profile.

3. **Integrity check manipulation** targets LINE VIPER's patching
   of Cisco ASA system integrity checks, surfacing divergence
   between on-device integrity check results and out-of-band
   verification using trusted reference images.

Each signal can independently trigger investigation of a
potentially compromised ASA device. Correlation across signals
on the same device significantly increases confidence.

## Threats addressed

| Threat vector | Criticality | Kill chain |
| --- | --- | --- |
| [AAA bypass for unauthorized access on network devices](../threats/aaa-bypass-for-unauthorized-access-on-network-devices.md) | Severe | Defense Evasion |
| [LINE VIPER shellcode loader on Cisco ASA](../threats/line-viper-shellcode-loader-on-cisco-asa.md) | Severe | Command & Control |
| [RayInitiator GRUB bootkit persistence on Cisco ASA](../threats/rayinitiator-grub-bootkit-persistence-on-cisco-asa.md) | Severe | Persistence |

## Signals

| Signal | Severity | Methodology | Effort | Rules | Platforms and status |
| --- | --- | --- | --- | --- | --- |
| [Cisco ASA Authentication Log Gap for Established Network Connections](#cisco-asa-authentication-log-gap-for-established-network-connections) | High | Anomaly | 6 | *None yet* | - |
| [Anomalous Reduction in Cisco ASA Syslog Message Volume](#anomalous-reduction-in-cisco-asa-syslog-message-volume) | Medium | Statistical | 7 | *None yet* | - |
| [Cisco ASA System Integrity Check Result Inconsistency](#cisco-asa-system-integrity-check-result-inconsistency) | Critical | Artifacts | 5 | *None yet* | - |

### Cisco ASA Authentication Log Gap for Established Network Connections

Detects the absence of expected Cisco ASA AAA authentication
syslog events for network connections that are otherwise visible
in traffic logs, indicating LINE VIPER's AAA bypass capability
is suppressing authentication records [1].

LINE VIPER hooks AAA processing in lina to allow actor-
controlled devices to connect without generating authentication
logs. In normal operation, all connections requiring
authentication generate syslog events (e.g., `%ASA-6-113015`,
`%ASA-6-113005`, `%ASA-6-713228` for VPN authentication).

Detection approach (negative signal / log gap):
- Establish baseline of expected authentication syslog message
  types and volumes per Cisco ASA device
- Correlate established VPN sessions or management connections
  (visible in `%ASA-6-602303` ISAKMP or NetFlow) against
  corresponding authentication syslog events
- Alert when connections are established or sustained without
  corresponding AAA authentication success or failure events
- Monitor for sustained periods (>10 minutes) of network
  activity from an external IP to the ASA without any
  associated authentication log entries

This is a statistical/absence-based signal. Tuning requires
a well-established baseline. Note that some connections (e.g.,
pre-shared key VPNs configured without AAA) may legitimately
lack authentication logs — these must be documented and
excluded.

- **Data:** Partial. - Cisco ASA syslog at minimum severity level 6 (informational) to a centralised SIEM - NetFlow/IPFIX or connection logs to correlate traffic with authentication events - Documented baseline of legitimate non-AAA connections - SIEM correlation rules capable of absence/gap detection across multiple event types Preferred log sources: - Cisco ASA syslog forwarded to SIEM (all severity levels) - NetFlow from upstream infrastructure - Cisco Identity Services Engine (ISE) RADIUS/TACACS+ logs as supplementary authentication record source
- **Entities:** Authentication, IP Address, Hostname, Network Connection
- **Implemented by:** *no rule yet*
- **UUID:** `0114324a-80a5-46cb-a75c-6f4a2301b7e5`

### Anomalous Reduction in Cisco ASA Syslog Message Volume

Detects statistical anomalies in Cisco ASA syslog output volume
or message type distribution that may indicate LINE VIPER's
syslog suppression capability is filtering specific message
categories to conceal malicious activity [1].

LINE VIPER suppresses specific syslog messages on the
compromised ASA device. This manifests as an unexpected drop
in the volume of particular syslog message types (e.g.,
authentication events, connection events, crypto events) while
the device continues to process traffic.

Detection criteria:
- Statistical baseline deviation: syslog message volume for
  specific facility/severity combinations drops below a defined
  threshold relative to observed traffic volume on the device
- Absence of expected recurring syslog message types during
  periods of known device activity (e.g., no `%ASA-6-302013`
  TCP connection events during periods with confirmed TCP flows)
- Sudden reduction in aggregate syslog event rate from an ASA
  device without a corresponding reduction in handled traffic
  or known maintenance window
- Disappearance of specific message IDs that were previously
  consistently present in the syslog stream

This signal requires a well-established baseline syslog profile
per device. Syslog gaps caused by network issues between the
ASA and syslog server must be distinguished from in-device
suppression through cross-validation with alternative telemetry.

- **Data:** Partial. - Centralised syslog collection from all Cisco ASA devices - Historical syslog baseline per device (minimum 4 weeks) - Statistical analysis capability in SIEM (volume trending, anomaly scoring) - Supplementary traffic telemetry (NetFlow, SNMP interface counters) for cross-validation of device activity levels Preferred log sources: - Cisco ASA syslog (all facility levels forwarded to SIEM) - SNMP interface counter polling for traffic volume baseline - NetFlow as independent traffic volume indicator
- **Entities:** Hostname, Software
- **Implemented by:** *no rule yet*
- **UUID:** `10482800-4d71-4246-93f4-6edfc4705b86`

### Cisco ASA System Integrity Check Result Inconsistency

Detects divergence between Cisco ASA on-device system integrity
check results and out-of-band verification of device image
integrity, indicating LINE VIPER has patched the integrity
checking mechanism to return falsely clean results [1].

LINE VIPER patches Cisco ASA system integrity checks within
the lina binary to return results indicating the device is
uncompromised, even when malicious modifications are present
in memory or on disk. This means the standard `show
version` or Cisco's ROMMON integrity verification may report
a clean state on a compromised device.

Detection approach:
- Collect Cisco ASA integrity check results via standard
  management interfaces (`show version`, `verify /sha-512
  &lt;image>`, Cisco Trust Anchor Technologies where available)
- Independently verify image integrity by extracting the boot
  image hash via out-of-band access (ROMMON/console) or
  comparing against Cisco Software Checker hashes for the
  specific firmware version
- Alert on any discrepancy between on-device integrity check
  output and independently computed reference hashes
- Monitor for changes in integrity check output format or
  unexpectedly clean results following known indicators of
  compromise on the device

Given that LINE VIPER targets firmware versions 9.12(4)67
and 9.14(4)24, these specific versions warrant priority
integrity verification when detected in the environment.

- **Data:** Partial. - Cisco ASA management access for `verify` and `show version` command execution - Out-of-band console or ROMMON access capability for independent verification - Reference hash library for targeted Cisco ASA firmware versions (from Cisco CCO/Software Checker) - Scheduled integrity check process (automated preferred) Preferred log sources: - Cisco ASA management plane command output (collected via automated scripts or Cisco DNA Center) - Cisco PSIRT advisories and Software Checker for reference hashes - ROMMON console output for independent boot image hash
- **Entities:** Hostname, Software, File Hash
- **Implemented by:** *no rule yet*
- **UUID:** `9666e19f-f48d-4a0b-bb3e-0efbd69e8eac`

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1556`](https://attack.mitre.org/techniques/T1556) | Modify Authentication Process | Persistence, Defense Impairment, Credential Access | *No rule* | Adversaries may modify authentication mechanisms and processes to access user credentials or enable otherwise unwarranted access to accounts. |
| [`T1014`](https://attack.mitre.org/techniques/T1014) | Rootkit | Stealth | *No rule* | Adversaries may use rootkits to hide the presence of programs, files, network connections, services, drivers, and other system components. |
| [`T1040`](https://attack.mitre.org/techniques/T1040) | Network Sniffing | Credential Access, Discovery | *No rule* | Adversaries may passively sniff network traffic to capture information about an environment, including authentication material passed over the network. |
| [`T1550`](https://attack.mitre.org/techniques/T1550) | Use Alternate Authentication Material | Lateral Movement | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may use alternate authentication material, such as password hashes, Kerberos tickets, and application access tokens, in order to move laterally within an environment and bypass normal system access controls. |
| [`T1562`](https://attack.mitre.org/techniques/T1562) | Impair Defenses | Defense Evasion | *No rule* | Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms. |
| [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) | Impair Defenses: Disable or Modify Tools | Defense Evasion | *No rule* | Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Detect LINE VIPER Defence Evasion on Cisco ASA
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
        thr2{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr3{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect LINE VIPER Defence<br>Evasion on Cisco ASA"])
    end
    subgraph lane3["Signals"]
        sig1(("Cisco ASA Authentication<br>Log Gap for Established<br>Network Connections"))
        sig2(("Anomalous Reduction in<br>Cisco ASA Syslog Message<br>Volume"))
        sig3(("Cisco ASA System Integrity<br>Check Result Inconsistency"))
    end
    thr1 --> obj1
    thr2 --> obj1
    thr3 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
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
| Threat | [AAA bypass for unauthorized access on network devices](../threats/aaa-bypass-for-unauthorized-access-on-network-devices.md) | Upstream |
| Threat | [LINE VIPER shellcode loader on Cisco ASA](../threats/line-viper-shellcode-loader-on-cisco-asa.md) | Upstream |
| Threat | [RayInitiator GRUB bootkit persistence on Cisco ASA](../threats/rayinitiator-grub-bootkit-persistence-on-cisco-asa.md) | Upstream |
| Signal | [Anomalous Reduction in Cisco ASA Syslog Message Volume](detect-line-viper-defence-evasion-on-cisco-asa.md#anomalous-reduction-in-cisco-asa-syslog-message-volume) | Downstream |
| Signal | [Cisco ASA Authentication Log Gap for Established Network Connections](detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-authentication-log-gap-for-established-network-connections) | Downstream |
| Signal | [Cisco ASA System Integrity Check Result Inconsistency](detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-system-integrity-check-result-inconsistency) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `7c0f2788-690e-4d34-b9eb-5f76e7363ccc` |
| Schema | `objective::1.0` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
