[Catalogue](../README.md) / [Threat vectors](README.md)

# Malicious kernel module

*Threat vector · `threat::1.0` · version 1 · modified 2024-12-03 · TLP:CLEAR*

Adversaries may attempt to modify Linux kernel parameters or load/unload kernel 
modules to alter system behavior, hide malicious activities, or install rootkits. 
By operating at the kernel level, attackers can gain persistent and stealthy 
control over a system, intercepting system calls, hiding processes, files, 
or network connections.  

For example, an attacker with root access might execute insmod malicious_module.ko 
to load a malicious kernel module that conceals their presence and activities. 
Kernel rootkits like Adore-ng or Suterusu are examples of tools used for such purposes. 
These rootkits can hide network connections, processes, and files, effectively 
masking the adversary's footprint on the system.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Linux, Windows::Desktop, Web Servers, Azure::Compute::Virtual Machines |
| Actors | [Enterprise] Turla, Turla, [Enterprise] APT38, Lazarus Group, [Enterprise] APT28, APT28, [Enterprise] APT41, APT41, [Enterprise] Equation, Equation Group |
| ATT&CK | [`T1547.006`](https://attack.mitre.org/techniques/T1547/006) Boot or Logon Autostart Execution: Kernel Modules and Extensions<br>[`T1014`](https://attack.mitre.org/techniques/T1014) Rootkit |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have root-level access to the Linux system to modify kernel 
parameters or load malicious kernel modules.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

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
        kc6(["Persistence<br>this threat"])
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
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Impairement<br>Data Breach<br>Business disruption<br>Reputational Damages | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Elevation of privilege<br>Alter behavior<br>Modify configuration<br>Tampering<br>Software installation | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Influence or alter human behavior<br>Modify configuration or services<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Software installation or code modification |
| Viability | Environment dependent | Depends |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Turla](https://attack.mitre.org/groups/G0010)<br>*also IRON HUNTER, Group 88, Waterbug, WhiteBear and 5 more* | `att&ck::G0010` | att&ck | [Turla](https://attack.mitre.org/groups/G0010) is a cyber espionage threat group that has been attributed to Russia's Federal Security Service (FSB). |
| Turla | `misp::fa80877c-f509-4daf-8b62-20aba1635f68` | misp | A 2014 Guardian article described Turla as: 'Dubbed the Turla hackers, initial intelligence had indicated western powers were key targets, but it was later determined embassies for Eastern Bloc nations were of more interest. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT41](https://attack.mitre.org/groups/G0096)<br>*also Wicked Panda, Brass Typhoon, BARIUM* | `att&ck::G0096` | att&ck | [APT41](https://attack.mitre.org/groups/G0096) is a threat group that researchers have assessed as Chinese state-sponsored espionage group that also conducts financially-motivated operations. |
| APT41 | `misp::9c124874-042d-48cd-b72b-ccdc51ecbbd6` | misp | APT41 is a prolific cyber threat group that carries out Chinese state-sponsored espionage activity in addition to financially motivated activity potentially outside of state control. |
| [[Enterprise] Equation](https://attack.mitre.org/groups/G0020) | `att&ck::G0020` | att&ck | [Equation](https://attack.mitre.org/groups/G0020) is a sophisticated threat group that employs multiple remote access tools. |
| Equation Group | `misp::7036fb3d-86b7-4d9c-bc66-1e1ead8b7840` | misp | The Equation Group is a highly sophisticated threat actor described by its discoverers at Kaspersky Labs as one of the most sophisticated cyber attack groups in the world, operating alongside but always from a position of superiority with… |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1547.006`](https://attack.mitre.org/techniques/T1547/006) | Boot or Logon Autostart Execution: Kernel Modules and Extensions | Persistence, Privilege Escalation | *No rule* | Adversaries may modify the kernel to automatically execute programs on system boot. |
| [`T1014`](https://attack.mitre.org/techniques/T1014) | Rootkit | Stealth | *No rule* | Adversaries may use rootkits to hide the presence of programs, files, network connections, services, drivers, and other system components. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.tenable.com/audits/items/CIS_Rocky_Linux_8_v1.0.0_L2_Server.audit:f8ad5ed0d2bf2cf013b2f74b7a9fc2b9](https://www.tenable.com/audits/items/CIS_Rocky_Linux_8_v1.0.0_L2_Server.audit:f8ad5ed0d2bf2cf013b2f74b7a9fc2b9) |
| Public | 2 | [https://redcanary.com/threat-detection-report/techniques/kernel-modules-and-extensions/](https://redcanary.com/threat-detection-report/techniques/kernel-modules-and-extensions/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `83343a35-daa0-41a2-ae09-6876b3ef9c11` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-12-03` |
| Modified | `2024-12-03` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
