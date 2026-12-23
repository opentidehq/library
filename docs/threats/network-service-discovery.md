[Catalogue](../README.md) / [Threat vectors](README.md)

# Network service discovery

*Threat vector · `threat::1.0` · version 1 · modified 2025-02-04 · TLP:CLEAR*

Network service discovery is the process of identifying and mapping
the services and applications running on a network. This can include
discovering open ports, protocols, and services, as well as identifying
the operating systems and devices connected to the network. Devices that
support NSD include printers, webcams, HTTPS servers, and other mobile
devices ref [1].  

Adversaries may attempt to get a listing of services running on remote hosts, 
including those that may be vulnerable to remote software exploitation. 
Methods to acquire this information include port scans and vulnerability 
scans, using tools that are brought onto a system.  

### Types of Network Service Discovery:

- Active Scanning: Sending probes to the network to gather information
about the services and devices connected.
- Passive Scanning: Monitoring network traffic to gather information
about the services and devices connected.
- OS Detection: Identifying the operating system and device type
connected to the network.

### Some of the tools which can be used for network service discovery:

- Nmap: A popular network scanning tool that can perform active and
passive scanning.
- Netcat - this tool is a command-line utility scanning tool across
network connections over TCP and UDP protocols. It scan ports, transfer
files, create chat servers, and perform HTTP requests ref [7].  
- MASSCAN - Internet-scale port scanner. It can scan the entire network
in a very short interval of time ref [8].   
- OpenVAS: A vulnerability scanner that can perform network service
discovery and identify potential vulnerabilities.
- Nessus: A vulnerability scanner that can perform network service
discovery and identify potential vulnerabilities.
- Wireshark: A network protocol analyzer that can be used to monitor
network traffic and identify services and devices connected.
- Netstat (net commands Windows): A command-line tool that can be used
to view active
network connections and listening ports.
- Native Bonjour application
- Intermapper tool: Stands out for its strong focus on visual network
discovery and mapping. A free 30-day trial is available on request.
- NetBrain: Goes beyond traditional network discovery tools, offering
a comprehensive solution for visualizing, managing, and automating
hybrid networks.

Example for such activity could be scan port in a specific ip and
port ranges.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Localised incident |
| Kill chain | Discovery |
| Surface | Industrial IoT::IoT Gateways, Mobile, Active Directory, AWS::Networking::VPC, Azure, Windows, Linux, macOS, Web Servers::Apache HTTP, Mobile::Android, Mobile::iOS, Routers, Windows::Desktop, Firewalls, Data Link Layer::VLAN, Switches, Customer Support, Printers::Multi-Function Peripherals, Web Servers |
| Actors | [Enterprise] Lazarus Group, Lazarus Group |
| ATT&CK | [`T1046`](https://attack.mitre.org/techniques/T1046) Network Service Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** An adversary is looking to exploit native system applications
or to use enumeration external tools in an attempt to find
an entry network point.

**Kill chain** (phase 10 of 18, stage Network Propagation): … Command & Control → Pivoting → **Discovery** → Privilege Escalation → Execution …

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
        kc10(["Discovery<br>this threat"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>Abuse of Windows Utilities"])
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
    class kc10 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc10 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc12 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Impairement<br>Lose Capabilities<br>Nuisance | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Dwelling<br>Infrastructure Compromise<br>Tampering | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Discovery | Techniques that allow an attacker to gain knowledge about a system and its network environment. |

## Surface

| Surface | Description |
| --- | --- |
| Industrial IoT::IoT Gateways | Industrial IoT edge gateways |
| Mobile | Mobile operating systems (Android, iOS) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| AWS::Networking::VPC | Amazon Virtual Private Cloud |
| Azure | Microsoft Azure cloud platform |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Web Servers::Apache HTTP | Apache HTTP Server |
| Mobile::Android | Google Android mobile operating system (all versions) |
| Mobile::iOS | Apple iOS mobile operating system (all versions) |
| Routers | Network routers |
| Windows::Desktop | Microsoft Windows desktop editions |
| Firewalls | Network firewall appliances and software |
| Data Link Layer::VLAN | IEEE 802.1Q VLAN tagging |
| Switches | Network switches |
| Customer Support | Customer support and helpdesk platforms |
| Printers::Multi-Function Peripherals | Multi-function devices combining print, scan, fax and copy capabilities |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1046`](https://attack.mitre.org/techniques/T1046) | Network Service Discovery | Discovery | *No rule* | Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Network service discovery
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Discovery"]
        thr1{{"Network service discovery"}}
    end
    subgraph lane2["Execution"]
        thr2{{"Abuse of Windows Utilities"}}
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
| `implements` | [Abuse of Windows Utilities](abuse-of-windows-utilities.md) | atomicity | Some of the build-in Windows utilities can be used for network discovery. For example, net commands (net stat, net config, net view, net user, net session and others). |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://developer.android.com/training/connect-devices-wirelessly/nsd](https://developer.android.com/training/connect-devices-wirelessly/nsd) |
| Public | 2 | [https://en.wikipedia.org/wiki/Service_discovery](https://en.wikipedia.org/wiki/Service_discovery) |
| Public | 3 | [https://www.w3.org/TR/discovery-api/](https://www.w3.org/TR/discovery-api/) |
| Public | 4 | [https://www.servicenow.com/products/it-operations-management/what-is-network-discovery.html](https://www.servicenow.com/products/it-operations-management/what-is-network-discovery.html) |
| Public | 5 | [https://medium.com/@andrenogueira.dev/network-service-discovery-on-android-simplifying-device-communication-5de1d2d9996b](https://medium.com/@andrenogueira.dev/network-service-discovery-on-android-simplifying-device-communication-5de1d2d9996b) |
| Public | 6 | [https://www.bleepingcomputer.com/sysadmin/guides/best-network-discovery-tools/](https://www.bleepingcomputer.com/sysadmin/guides/best-network-discovery-tools/) |
| Public | 7 | [https://linuxize.com/post/netcat-nc-command-with-examples/](https://linuxize.com/post/netcat-nc-command-with-examples/) |
| Public | 8 | [https://github.com/robertdavidgraham/masscan](https://github.com/robertdavidgraham/masscan) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `fd0542bd-1541-42a7-8c07-0e073a198a53` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-02-04` |
| Modified | `2025-02-04` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
