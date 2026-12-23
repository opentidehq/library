[Catalogue](../README.md) / [Threat vectors](README.md)

# Abusing Lolbins to Enumerate Network Configuration

*Threat vector · `threat::1.0` · version 1 · modified 2025-01-14 · TLP:CLEAR*

System Network Configuration Discovery refers to an adversary’s effort to gather
and enumerate network-related information from compromised systems. This activity 
is often a precursor to more aggressive tactics, including lateral movement 
or data exfiltration. By executing commands or employing specific utilities to 
determine active network interfaces, routing tables, firewall states, and open ports, 
threat actors can map out an organization’s network architecture. 
This information allows them to identify potential choke points, pivot opportunities, 
and security gaps that could be exploited in subsequent stages of an attack.

## Common Tools & Commands
### Windows  

1) cmd.exe:
  - `ipconfig` to display IP addresses and network interfaces. 
  - `netstat` to list active TCP/UDP connections and listening ports.
  - `route print` to display routing tables.  

2) powershell.exe: 
  - `Get-NetIPConfiguration` to display IP addresses and network interfaces. 
  - `Get-NetTCPConnection` to display active network connections.
  - `Get-NetRoute` to display routing tables.  

3) netsh.exe: 
  - `netsh interface ip show config` for advanced interface information. 
  - `netsh interface ip show dns` to display DNS settings.

4) nslookup.exe: 
  - `nslookup <domain_name>` to display DNS records for a domain name. 

5) wmic.exe: 
  - `wmic nic get` to display network interface settings.
  - `wmic route get` to display routing tables.

### Linux and macOS 
  - `ifconfig` or `ip` to show IP address configuration and network interfaces.  
  - `arp` to examine the ARP table for link-layer address mapping.  
  - `netstat` or `ss` to display active connections and listening services.  
  - `route` to view or modify the IP routing table.  
  - `iptables`, `firewall-cmd`, `ufw` to query or adjust firewall settings.  
  - `dig` to query DNS servers and display DNS records.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Discovery |
| Surface | Windows, macOS, Linux, Windows::Desktop, Web Servers, Switches |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] TeamTNT, TeamTNT, [Enterprise] APT28, APT28 |
| ATT&CK | [`T1016`](https://attack.mitre.org/techniques/T1016) System Network Configuration Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have the capability to run network configuration commands on 
endpoints or servers, potentially with elevated privileges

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
    class kc10 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc10 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach<br>Business disruption<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Dwelling | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Active or passive extended presence in the target, which performs adversarial operations continuously. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Discovery | Techniques that allow an attacker to gain knowledge about a system and its network environment. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| macOS | Apple macOS operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Switches | Network switches |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] TeamTNT](https://attack.mitre.org/groups/G0139) | `att&ck::G0139` | att&ck | [TeamTNT](https://attack.mitre.org/groups/G0139) is a threat group that has primarily targeted cloud and containerized environments. |
| TeamTNT | `misp::27de6a09-844b-4dcb-9ff9-7292aad826ba` | misp | In early Febuary, 2021 TeamTNT launched a new campaign against Docker and Kubernetes environments. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1016`](https://attack.mitre.org/techniques/T1016) | System Network Configuration Discovery | Discovery | *No rule* | Adversaries may look for details about the network configuration and settings, such as IP and/or MAC addresses, of systems they access or through information discovery of remote systems. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/5db16825-81bd-4923-a8d6-d6a13a59832a/](https://research.splunk.com/endpoint/5db16825-81bd-4923-a8d6-d6a13a59832a/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `fc858766-0618-4a4f-973c-526402a83582` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-01-14` |
| Modified | `2025-01-14` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
