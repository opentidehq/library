[Catalogue](../README.md) / [Threat vectors](README.md)

# Host information gathering in Linux systems

*Threat vector · `threat::1.0` · version 1 · modified 2025-08-07 · TLP:CLEAR*

Host information gathering in Linux can be a part of a reconnaissance
process, allowing threat actors to understand the target system details and
configuration, collect valuable information and identify potential
vulnerabilities on the host.  

### Possible information gathering on Linux system

- A hostname and domain name - a threat actor may use the `hostname` command
  to retrieve the system's hostname and domain name.
- IP address: usage of `ip addr` or `ifconfig` commands can retrieve the
  system's IP address. The IP address of the system is a valuable piece of
  information for future collection and reconnaissance activities.
- Network interface configuration: the command `ip link` or `ifconfig` is
  used to retrieve information about network interfaces, including IP
  addresses, subnet masks, and default gateways.
- Operating system and version: a threat actor can use `uname -a` or
  `cat /etc/os-release` command to retrieve information about the operating
  system and its version. A command like `uname` can display information
  about the system, for example the kernel name, version, and the Linux
  architecture.  
- Kernel Version: with the command `uname -r` an attacker can retrieve the
  kernel version of a targeted system.
- CPU architecture: a threat actor may use the `uname -m` command to
  retrieve the CPU architecture. A threat actor may also use `lscpu` on Linux
  to gather CPU's capabilities like model information, number of cores,
  speeds, flags, virtualisation capabilities and other CPU related
  parameters ref [3]. 
- Memory and disk information: an attacker can use `-m` and `df -h` commands
  to retrieve information about memory and disk usage. With other commands
  like `df`, `fdisk`, or `mount` they can check the system storage and to
  find the disks attached to the system ref [2], [3].  
- Whois lookup: a threat actor can perform the command `whois` &lt;domain_name>
  to retrieve which are the registered domains in the database record on
  the host.
- Name server lookup: a threat actor can use `nslookup` on Linux to get the
  information from a DNS server. It queries DNS to obtain a domain name, IP
  address mapping, or any other DNS record. This coomand can be used for a
  system gathering of information. 
- Environment variables: `env` or `printenv` can expose environment
  variables, which might include credentials, proxy settings, or session-
  related tokens useful for further exploitation.
- Running processes and services: commands like `ps aux`, `top` can help a
  threat actor to identify active processes and services, which may reveal
  misconfigured applications or listening services.
- Scheduled jobs: `crontab -l`, `cat /etc/crontab`, or reviewing
  `/etc/cron.*` directories can uncover automated tasks or persistence
  mechanisms.
- Listening ports and services: `ss -tuln` or `netstat -tuln` can show
  services listening on the host, along with the associated ports and
  protocols.  
  
### Known tools used for Linux information gathering

- Nmap: A network scanning tool that can be used to gather information about
  open ports and services.
- LinEnum: A tool that can be used to gather information about Linux
  systems, including user and group information.
- Zenmap - it's a network discovery and security auditing tool
- SPARTA - tool used in the scanning and enumeration phase of information
  gathering on Linux systems. This tool can be used for network scanning and
  collection of information, for example scan of IP ranges, network and
  domain names ref [4].

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Reconnaissance |
| Surface | Linux, Windows::Desktop |
| ATT&CK | [`T1082`](https://attack.mitre.org/techniques/T1082) System Information Discovery |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs an initial access to a Linux system.

**Kill chain** (phase 1 of 18, stage Initial Foothold): **Reconnaissance** → Weaponization → Delivery …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>this threat"])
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
    class kc1 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc1 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach<br>Identity Theft | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Reconnaissance | Researching, identifying and selecting targets using active or passive reconnaissance. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1082`](https://attack.mitre.org/techniques/T1082) | System Information Discovery | Discovery | *No rule* | An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.geeksforgeeks.org/linux-unix/kali-linux-information-gathering-tools](https://www.geeksforgeeks.org/linux-unix/kali-linux-information-gathering-tools) |
| Public | 2 | [https://www.redhat.com/en/blog/linux-system-info-commands](https://www.redhat.com/en/blog/linux-system-info-commands) |
| Public | 3 | [https://medium.com/@velmuruganofficial/top-15-advanced-and-best-information-gathering-tools-67f07550e502](https://medium.com/@velmuruganofficial/top-15-advanced-and-best-information-gathering-tools-67f07550e502) |
| Public | 4 | [https://www.geeksforgeeks.org/linux-unix/sparta-tool-in-kali-linux](https://www.geeksforgeeks.org/linux-unix/sparta-tool-in-kali-linux) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4f0f3e9c-8d61-422c-9c13-809aa75cab59` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-08-06` |
| Modified | `2025-08-07` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
