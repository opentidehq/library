[Catalogue](../README.md) / [Detection objectives](README.md)

# Detect LINE VIPER ICMP Covert Channel on Network Devices

*Detection objective · `objective::1.0` · version 1 · modified 2026-06-18 · TLP:CLEAR*

This detection objective targets the secondary LINE VIPER command
and control channel that uses crafted ICMP Echo Requests to deliver
encrypted tasking commands to the compromised Cisco ASA device, with
results returned over raw TCP connections using high-ephemeral ports.

The dual-protocol design — ICMP inbound, TCP outbound — is
deliberately asymmetric to complicate correlation. The ICMP tasking
channel is not sent to the WAN interface but is instead tunnelled
through an established VPN session to a LAN interface, evading
WAN-focused monitoring.

Detection relies on identifying statistically anomalous ICMP traffic
reaching LAN interfaces of network devices (particularly Cisco ASA)
via VPN tunnels, combined with correlation of unexpected outbound
raw TCP connections from the same device on high-ephemeral ports in
temporal proximity to the ICMP events.

| Property | Value |
| --- | --- |
| Priority | High |
| Type | Threat |
| Composition | Sequence |
| Investment | Significant |
| Threats addressed | [ICMP tasking with TCP response on network devices](../threats/icmp-tasking-with-tcp-response-on-network-devices.md) |
| Signals | 2 signals |
| Detection rules | 0 rules |
| ATT&CK | [`T1095`](https://attack.mitre.org/techniques/T1095) Non-Application Layer Protocol<br>[`T1571`](https://attack.mitre.org/techniques/T1571) Non-Standard Port<br>[`T1573.001`](https://attack.mitre.org/techniques/T1573/001) Encrypted Channel: Symmetric Cryptography<br>[`T1573.002`](https://attack.mitre.org/techniques/T1573/002) Encrypted Channel: Asymmetric Cryptography<br>[`T1480.001`](https://attack.mitre.org/techniques/T1480/001) Execution Guardrails: Environmental Keying |

> [!WARNING]
> 2 of 2 signals have no implementing rule yet: *Anomalous ICMP Traffic to Cisco ASA LAN Interface via VPN*, *Unexpected Outbound Raw TCP from Cisco ASA on High Ephemeral Ports*.

**On this page:** [Composition](#composition) · [Threats addressed](#threats-addressed) · [Signals](#signals) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Composition

**Sequence**: Signals must be tracked across time, and correlated based on a succession of events. Particularly useful for weak signals, but which assembled over time with reinforcing signal provide a high fidelity detection - for example, anomalous logons.

The two signals in this objective are most effective when
correlated as a temporal sequence: anomalous ICMP reaching the
ASA LAN interface should be followed shortly by an unexpected
outbound raw TCP connection from the ASA on a high-ephemeral port
to an attacker-controlled IP.

The sequence detection windows should be bounded (e.g., within
30-120 seconds) as LINE VIPER responds promptly to tasking. Each
signal independently provides value but both together provide
high-confidence detection of active ICMP C2 tasking:

1. **ICMP anomaly signal** fires on unusual ICMP traffic patterns
   to ASA LAN interfaces via VPN.
2. **Outbound TCP signal** fires on unexpected raw TCP connections
   from the ASA to non-standard ports on external IPs.

Correlating the same ASA device (Hostname/IP) across both signals
within the detection window confirms active C2 activity.

## Threats addressed

| Threat vector | Criticality | Kill chain |
| --- | --- | --- |
| [ICMP tasking with TCP response on network devices](../threats/icmp-tasking-with-tcp-response-on-network-devices.md) | High | Command & Control |

## Signals

| Signal | Severity | Methodology | Effort | Rules | Platforms and status |
| --- | --- | --- | --- | --- | --- |
| [Anomalous ICMP Traffic to Cisco ASA LAN Interface via VPN](#anomalous-icmp-traffic-to-cisco-asa-lan-interface-via-vpn) | High | Anomaly | 5 | *None yet* | - |
| [Unexpected Outbound Raw TCP from Cisco ASA on High Ephemeral Ports](#unexpected-outbound-raw-tcp-from-cisco-asa-on-high-ephemeral-ports) | High | Behavioural | 4 | *None yet* | - |

### Anomalous ICMP Traffic to Cisco ASA LAN Interface via VPN

Detects unusual ICMP Echo Request traffic directed at the LAN
interface of a Cisco ASA device originating from VPN-connected
clients, consistent with LINE VIPER ICMP-based C2 tasking [1].

In observed LINE VIPER operations, ICMP tasking is not sent
to the WAN interface but tunnelled through an established VPN
session to reach the LAN interface. This is unusual as ICMP
traffic to network appliance interfaces from VPN clients is
uncommon in most environments.

Detection criteria:
- ICMP Echo Requests destined for the ASA's internal (LAN)
  interface IP addresses originating from VPN tunnel sources
- ICMP payloads exceeding typical ping sizes (>64 bytes)
  or containing high-entropy content inconsistent with standard
  ping tools
- ICMP Echo Requests from VPN client IPs not associated with
  legitimate network diagnostic activity (no prior session
  pattern, unusual time of day, single host sending repeated
  large ICMP packets)
- Absence of corresponding ICMP Echo Replies from the ASA
  (LINE VIPER may not respond via ICMP, only via raw TCP)

Tuning note: Establish a baseline of legitimate ICMP traffic
to ASA LAN interfaces from VPN clients — this is typically
near zero in production environments and thresholds should
be set accordingly.

- **Data:** Partial. - Network flow logs or packet capture covering traffic to Cisco ASA LAN interface IPs - VPN session logs to correlate source IPs with established VPN tunnel clients - ICMP traffic logging with payload size visibility - Firewall or network monitoring logs capturing intra-VPN traffic patterns Preferred log sources: - Cisco ASA syslog (ICMP inspection logs, VPN session logs) - NetFlow/IPFIX from upstream router or switch - Zeek conn.log and icmp.log - NGFW with ICMP inspection and logging enabled
- **Entities:** IP Address, Protocol, Network Connection, Hostname
- **Implemented by:** *no rule yet*
- **UUID:** `baad1929-d23a-4a58-a269-e49244a22ea6`

### Unexpected Outbound Raw TCP from Cisco ASA on High Ephemeral Ports

Detects unexpected outbound TCP connections initiated from a
Cisco ASA device to external IP addresses using high-ephemeral
source and/or destination ports, consistent with LINE VIPER
returning ICMP tasking results over raw TCP [1].

LINE VIPER responds to ICMP tasking by initiating raw TCP
connections to the attacker's infrastructure using high-
ephemeral ports (typically >32768). This is anomalous behaviour
for a Cisco ASA, which should not be initiating arbitrary
outbound TCP connections on high ephemeral ports to external
hosts that are not part of established VPN, management, or
update sessions.

Detection criteria:
- Outbound TCP SYN packets from Cisco ASA management or internal
  interface IP to external IP addresses on ports >32768
- Connection attempts from the ASA itself (not from clients
  behind the ASA) that do not correspond to known management
  protocols (SSH, HTTPS/443, SNMP, NTP, etc.)
- Connections to external IPs not in an approved list of
  management, NTP, syslog, or update server destinations
- Short-lived TCP connections with small data transfer volumes
  (task results are likely compact) following anomalous inbound
  ICMP events

Key distinction: this signal monitors traffic originating FROM
the ASA device's own IP address, not from clients NAT'd through
the ASA. This requires flow visibility on the upstream router
or switch, not just firewall logs.

- **Data:** Partial. - Network flow logs from the upstream router or switch showing connections originating from the ASA device IP - Allowlist of legitimate outbound destinations and ports for the ASA device (management, NTP, syslog, etc.) - NetFlow/IPFIX or equivalent flow telemetry Preferred log sources: - Cisco ASA syslog with connection logging enabled - NetFlow/IPFIX from upstream infrastructure - Zeek conn.log scoped to ASA device IPs as source - NGFW inspection rules targeting ASA management IPs
- **Entities:** IP Address, Port, Network Connection, Hostname
- **Implemented by:** *no rule yet*
- **UUID:** `4d828106-7e97-4830-8e49-2454a84a0621`

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1480.001`](https://attack.mitre.org/techniques/T1480/001) | Execution Guardrails: Environmental Keying | Stealth | *No rule* | Adversaries may environmentally key payloads or other features of malware to evade defenses and constraint execution to a specific target environment. |
| [`T1095`](https://attack.mitre.org/techniques/T1095) | Non-Application Layer Protocol | Command and Control | *No rule* | Adversaries may use an OSI non-application layer protocol for communication between host and C2 server or among infected hosts within a network. |
| [`T1571`](https://attack.mitre.org/techniques/T1571) | Non-Standard Port | Command and Control | *No rule* | Adversaries may communicate using a protocol and port pairing that are typically not associated (for example, HTTPS over port 8088 or port 587 as opposed to the traditional port 443). |
| [`T1573.001`](https://attack.mitre.org/techniques/T1573/001) | Encrypted Channel: Symmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |
| [`T1573.002`](https://attack.mitre.org/techniques/T1573/002) | Encrypted Channel: Asymmetric Cryptography | Command and Control | *No rule* | Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Detect LINE VIPER ICMP Covert Channel on Network Devices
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
    class obj1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Threat | [ICMP tasking with TCP response on network devices](../threats/icmp-tasking-with-tcp-response-on-network-devices.md) | Upstream |
| Signal | [Anomalous ICMP Traffic to Cisco ASA LAN Interface via VPN](detect-line-viper-icmp-covert-channel-on-network-devices.md#anomalous-icmp-traffic-to-cisco-asa-lan-interface-via-vpn) | Downstream |
| Signal | [Unexpected Outbound Raw TCP from Cisco ASA on High Ephemeral Ports](detect-line-viper-icmp-covert-channel-on-network-devices.md#unexpected-outbound-raw-tcp-from-cisco-asa-on-high-ephemeral-ports) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d8372ac1-2740-4cb2-b834-2e1622380b7b` |
| Schema | `objective::1.0` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
