[Catalogue](../README.md) / [Threat vectors](README.md)

# Cron manipulation

*Threat vector · `threat::1.0` · version 1 · modified 2025-01-03 · TLP:CLEAR*

Suspicious cron activity refers to the insertion or modification of scheduled tasks
(cron jobs) on Unix-like systems (including Linux and macOS) in order to achieve 
or maintain unauthorized persistence. This technique takes advantage of the legitimate 
cron scheduling service to run malicious commands at regular intervals.  

In practice, a threat actor will add a hidden or obfuscated entry to `/etc/crontab`, 
user-specific cron files (e.g., `/var/spool/cron/`), or 
system-wide cron directories (e.g., `/etc/cron.d/`). 
These hidden entries often execute scripts that download additional malware, 
exfiltrate data, or establish a persistent backdoor.

Some known threat actors has leveraged cron-based jobs to deploy cryptocurrency miners 
and move laterally within compromised environments, often targeting cloud-based 
or containerized setups. 
Attackers have also been identified using stealthy cron modifications to maintain 
a foothold on victim systems, execute remote commands, and ensure that malicious binaries 
are relaunched even after a reboot.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Persistence |
| Surface | Linux, macOS, Web Servers, Windows::Desktop |
| Actors | [Enterprise] TeamTNT, TeamTNT, [Enterprise] APT38, Lazarus Group, [Enterprise] Wizard Spider, UNC1878 |
| ATT&CK | [`T1053.003`](https://attack.mitre.org/techniques/T1053/003) Scheduled Task/Job: Cron |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actor must already have privileged or administrative-level access 
on a Linux or Unix-like system to insert or modify cron entries.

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
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach<br>Business disruption<br>Operating costs<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Dwelling<br>Modify configuration<br>Elevation of privilege | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Modify configuration or services<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Web Servers | HTTP servers and reverse proxies |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] TeamTNT](https://attack.mitre.org/groups/G0139) | `att&ck::G0139` | att&ck | [TeamTNT](https://attack.mitre.org/groups/G0139) is a threat group that has primarily targeted cloud and containerized environments. |
| TeamTNT | `misp::27de6a09-844b-4dcb-9ff9-7292aad826ba` | misp | In early Febuary, 2021 TeamTNT launched a new campaign against Docker and Kubernetes environments. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1053.003`](https://attack.mitre.org/techniques/T1053/003) | Scheduled Task/Job: Cron | Execution, Persistence, Privilege Escalation | *No rule* | Adversaries may abuse the <code>cron</code> utility to perform task scheduling for initial or recurring execution of malicious code. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/f4bb7321-7e64-4d1e-b1aa-21f8b019a91f/](https://research.splunk.com/endpoint/f4bb7321-7e64-4d1e-b1aa-21f8b019a91f/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `22c2fc38-93f5-41ee-be2d-a7737fa2b936` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-01-03` |
| Modified | `2025-01-03` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
