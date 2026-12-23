[Catalogue](../README.md) / [Threat vectors](README.md)

# Linux kernel module injection from container

*Threat vector · `threat::1.0` · version 2 · modified 2023-01-10 · TLP:CLEAR*

Loadable Kernel Modules (LKM) can be used by adversaries to deliver 
sophisticated and hard to detect rootkits. Each event where kernel modules 
are loaded from a container should be investigated with the exeption of 
Security tools deployed in containers.

An injected kernel module is just code execution, and can in theory do 
more or less anything, but threat actors mostly use this for dwelling and 
for hiding their presence on a system.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Embedded, Linux, Orchestration::Kubernetes, Virtualisation::VMware ESXi |
| ATT&CK | [`T1547.006`](https://attack.mitre.org/techniques/T1547/006) Boot or Logon Autostart Execution: Kernel Modules and Extensions |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actor has already escalated privileges to root via an exploit on a 
unprivileged container host, or the threat actor exploited an application 
running in a highly privileged container, which means a host running 
highly privileged containers with CAP_NET_ADMIN or CAP_SYS_MODULE 
capabilities or Kubernetes pods running in privileged mode.

**Kill chain** (phase 7 of 18, stage Initial Foothold): … Exploitation → Persistence → **Defense Evasion** → Command & Control → Pivoting …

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
        kc7(["Defense Evasion<br>this threat"])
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
    class kc7 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc7 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Impairement<br>Lose Capabilities | Non-public information has been accessed from the outside, and successfully extracted.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Dwelling<br>Infrastructure Compromise<br>Repudiation<br>Software installation | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>Software installation or code modification |
| Viability | Environment dependent | Depends |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Embedded | Embedded and real-time operating systems |
| Linux | Linux-based operating systems (all distributions) |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Virtualisation::VMware ESXi | Broadcom VMware ESXi bare-metal Type 1 hypervisor |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1547.006`](https://attack.mitre.org/techniques/T1547/006) | Boot or Logon Autostart Execution: Kernel Modules and Extensions | Persistence, Privilege Escalation | *No rule* | Adversaries may modify the kernel to automatically execute programs on system boot. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.giac.org/paper/gsec/935/kernel-rootkits/101864](https://www.giac.org/paper/gsec/935/kernel-rootkits/101864) |
| Public | 2 | [https://www.zdnet.com/article/this-new-linux-malware-has-a-sneaky-way-of-staying-hidden/](https://www.zdnet.com/article/this-new-linux-malware-has-a-sneaky-way-of-staying-hidden/) |
| Public | 3 | [https://github.com/milabs/awesome-linux-rootkits](https://github.com/milabs/awesome-linux-rootkits) |
| Public | 4 | [https://www.debian.org/doc/manuals/securing-debian-manual/ch10s04.en.html](https://www.debian.org/doc/manuals/securing-debian-manual/ch10s04.en.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `dcccd7e5-9d3f-4b36-853a-5cd18a7ef752` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-01-09` |
| Modified | `2023-01-10` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
