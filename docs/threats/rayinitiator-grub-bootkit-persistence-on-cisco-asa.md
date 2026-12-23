[Catalogue](../README.md) / [Threat vectors](README.md)

# RayInitiator GRUB bootkit persistence on Cisco ASA

*Threat vector · `threat::1.1` · version 1 · modified 2026-06-18 · TLP:CLEAR*

RayInitiator is a sophisticated persistent multi-stage bootkit that
facilitates the deployment of LINE VIPER malware to Cisco ASA
(Adaptive Security Appliance) 5500-X series devices without secure
boot technology [1].

The bootkit is flashed directly to the compromised device's GRUB
bootloader and survives both reboots and firmware upgrades. The
targeted models were released in 2012, with an End of Life (EoL)
notice issued by Cisco in 2020. These older models lack
cryptographic verification of early boot software, making them
vulnerable to this type of attack [1].

#### Technical Implementation

RayInitiator operates through multiple stages to establish
persistence and deploy user-mode malware:

**Stage 0 - Initial Execution:** The GRUB bootloader is patched to
hijack boot execution. This initial patch hooks the firmware loading
process, specifically where "Booting...\n" is output to the console,
to call Stage 1 [1].

**Stage 1 - Loader Patching:** Stage 1 searches the Cisco ASA
loader in memory for code responsible for printing "done.\nBooting
the kernel" to the console after the Linux kernel loads. It
identifies this code by iterating through the hardcoded memory
region 0x400000-0x600000, locating the string, and searching for
specific assembly patterns. Once found, it patches the code to
transfer control to Stage 2 [1].

**Stage 2 - Kernel Preparation:** Stage 2 identifies Kernel Address
Space Layout Randomization (KASLR) offsets and copies Stage 3 into
Linux kernel memory. It locates the sched_getparam function within
the system call table and patches it to call Stage 3. Since lina
(the binary implementing most Cisco ASA functionality) calls
sched_getparam during loading, this triggers Stage 3 installation
[1].

**Stage 3 - Malware Deployment:** Stage 3 is responsible for
installing a small handler within the lina binary to execute LINE
VIPER shellcode loader in user-mode [1].

#### Operational Security

The deployment of LINE VIPER via a persistent bootkit, combined with
emphasis on defense evasion techniques, demonstrates a significant
increase in actor sophistication and operational security compared
to previous campaigns such as ArcaneDoor publicly documented in 2024
[1].

RayInitiator represents a significant advancement in firmware-level
persistence techniques targeting network infrastructure. The
multi-stage approach and ability to survive firmware upgrades makes
detection and remediation particularly challenging.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Substantial incident |
| Kill chain | Persistence |
| Surface | Routers, Switches, Embedded |
| ATT&CK | [`T1542.003`](https://attack.mitre.org/techniques/T1542/003) Pre-OS Boot: Bootkit<br>[`T1601.001`](https://attack.mitre.org/techniques/T1601/001) Modify System Image: Patch System Image<br>[`T1542.001`](https://attack.mitre.org/techniques/T1542/001) Pre-OS Boot: System Firmware |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Cisco ASA 5500-X series devices without secure boot technology,
lacking cryptographic verification of early boot software [1]. These
models were released in 2012 with an End of Life notice issued by
Cisco in 2020. All observed targeted models have either passed their
last day of support or reach end of support September 30, 2025 [1].
The absence of secure boot allows arbitrary modification of the GRUB
bootloader without cryptographic validation.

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
        kc7(["Defense Evasion<br>AAA bypass for<br>unauthorized access on<br>network devices"])
        kc8(["Command & Control<br>LINE VIPER shellcode<br>loader on Cisco ASA +2"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc7,kc8 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Lose Capabilities<br>Reputational Damages<br>National Security | Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>The vector execution will expose or destroy such sufficient critical information infrastructure that the country will have to intervene due to loss to key national or international functions. |
| Leverage | Infrastructure Compromise<br>Tampering<br>Dwelling | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Active or passive extended presence in the target, which performs adversarial operations continuously. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Routers | Network routers |
| Switches | Network switches |
| Embedded | Embedded and real-time operating systems |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1542.001`](https://attack.mitre.org/techniques/T1542/001) | Pre-OS Boot: System Firmware | Persistence, Stealth | *No rule* | Adversaries may modify system firmware to persist on systems.The BIOS (Basic Input/Output System) and The Unified Extensible Firmware Interface (UEFI) or Extensible Firmware Interface (EFI) are examples of system firmware that operate as… |
| [`T1542.003`](https://attack.mitre.org/techniques/T1542/003) | Pre-OS Boot: Bootkit | Persistence, Stealth | *No rule* | Adversaries may use bootkits to persist on systems. |
| [`T1601.001`](https://attack.mitre.org/techniques/T1601/001) | Modify System Image: Patch System Image | Defense Impairment | *No rule* | Adversaries may modify the operating system of a network device to introduce new capabilities or weaken existing defenses. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of RayInitiator GRUB bootkit persistence on Cisco ASA
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Persistence"]
        thr1{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
    end
    subgraph lane2["Defense Evasion"]
        thr5{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
    end
    subgraph lane3["Command & Control"]
        thr2{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr3{{"WebVPN authentication<br>abuse for C2 on Cisco ASA"}}
        thr4{{"ICMP tasking with TCP<br>response on network<br>devices"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 -.->|"enabled"| thr2
    thr4 -.->|"enabled"| thr2
    thr5 -.->|"enabled"| thr2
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
| `precedes` | [LINE VIPER shellcode loader on Cisco ASA](line-viper-shellcode-loader-on-cisco-asa.md) | sequence | RayInitiator deploys LINE VIPER shellcode loader into user-mode memory during the boot process by installing a handler in the lina binary (Stage 3). LINE VIPER is subsequently loaded from a specially crafted WebVPN client authentication request containing a partial PKCS7 certificate followed by shellcode [1]. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of RayInitiator GRUB bootkit persistence on Cisco ASA
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
        thr2{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
        thr3{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect LINE VIPER Defence<br>Evasion on Cisco ASA"])
    end
    subgraph lane3["Signals"]
        sig1(("Cisco ASA Authentication<br>Log Gap for Established<br>Network Connections"))
        sig2(("Anomalous Reduction in<br>Cisco ASA Syslog Message<br>Volume"))
        sig3(("Cisco ASA System Integrity<br>Check Result Inconsistency"))
    end
    thr2 --> obj1
    thr3 --> obj1
    thr1 --> obj1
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
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect LINE VIPER Defence Evasion on Cisco ASA](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md) | Downstream |
| Signal | [Anomalous Reduction in Cisco ASA Syslog Message Volume](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#anomalous-reduction-in-cisco-asa-syslog-message-volume) | Downstream |
| Signal | [Cisco ASA Authentication Log Gap for Established Network Connections](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-authentication-log-gap-for-established-network-connections) | Downstream |
| Signal | [Cisco ASA System Integrity Check Result Inconsistency](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-system-integrity-check-result-inconsistency) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `a6f331e0-292d-4d83-87a9-46aa149555dd` |
| Schema | `threat::1.1` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
