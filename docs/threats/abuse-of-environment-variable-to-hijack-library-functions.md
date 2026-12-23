[Catalogue](../README.md) / [Threat vectors](README.md)

# Abuse of environment variable to hijack library functions

*Threat vector · `threat::1.0` · version 1 · modified 2025-01-10 · TLP:CLEAR*

This threat vector focuses on the malicious use of the `LD_PRELOAD` environment 
variable on Linux systems to hook or hijack library function calls. Attackers, 
Red Teams, and advanced persistent threats leverage this trick to intercept and 
modify the behavior of dynamically linked libraries before the legitimate 
functions are called. By loading a rogue or malicious library via `LD_PRELOAD`, 
adversaries can achieve elevated privileges, persist on the target, and run 
arbitrary code under the guise of otherwise legitimate processes.    

Scenario example: 
- An attacker already possessing local or remote administrative access to a Linux 
host can set or modify the `LD_PRELOAD` environment variable in order to inject 
custom libraries during program execution.   

- When an application starts, the system dynamic linker reads the `LD_PRELOAD` variable 
and forces the loading of the malicious library.  

- The malicious library intercepts and potentially manipulates function calls—such as 
file I/O or network operations—allowing attackers to subvert security controls or 
execute code of their choice.

```bash
LD_PRELOAD=/tmp/malicious.so /usr/bin/anyApp
```

This indicates that a potentially unauthorized library (`/tmp/malicious.so`) is being 
force-loaded into `anyApp`.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Linux, Container Runtime::Docker, Orchestration::Kubernetes, Windows::Desktop, Web Servers, Log Management |
| Actors | [Enterprise] TeamTNT, TeamTNT, [Enterprise] APT37, APT37 |
| ATT&CK | [`T1574.006`](https://attack.mitre.org/techniques/T1574/006) Hijack Execution Flow: Dynamic Linker Hijacking |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actor must have sufficient privileges to modify environment variables or 
system configurations and deploy malicious libraries in the filesystem in order 
to hijack library calls via LD_PRELOAD.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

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
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>this threat"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Business disruption<br>Monetary Loss<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Elevation of privilege<br>Modify configuration<br>Software installation<br>Infrastructure Compromise<br>Alter behavior | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Software installation or code modification<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Influence or alter human behavior |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| Container Runtime::Docker | Docker Engine container runtime |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Log Management | Dedicated log management and log aggregation solutions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] TeamTNT](https://attack.mitre.org/groups/G0139) | `att&ck::G0139` | att&ck | [TeamTNT](https://attack.mitre.org/groups/G0139) is a threat group that has primarily targeted cloud and containerized environments. |
| TeamTNT | `misp::27de6a09-844b-4dcb-9ff9-7292aad826ba` | misp | In early Febuary, 2021 TeamTNT launched a new campaign against Docker and Kubernetes environments. |
| [[Enterprise] APT37](https://attack.mitre.org/groups/G0067)<br>*also InkySquid, ScarCruft, Reaper, Group123 and 2 more* | `att&ck::G0067` | att&ck | [APT37](https://attack.mitre.org/groups/G0067) is a North Korean state-sponsored cyber espionage group that has been active since at least 2012. |
| APT37 | `misp::50cd027f-df14-40b2-aa22-bf5de5061163` | misp | APT37 has likely been active since at least 2012 and focuses on targeting the public and private sectors primarily in South Korea. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1574.006`](https://attack.mitre.org/techniques/T1574/006) | Hijack Execution Flow: Dynamic Linker Hijacking | Execution, Stealth | *No rule* | Adversaries may execute their own malicious payloads by hijacking environment variables the dynamic linker uses to load shared libraries. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/35c50572-a70b-452f-afa9-bebdf3c3ce36/](https://research.splunk.com/endpoint/35c50572-a70b-452f-afa9-bebdf3c3ce36/) |
| Public | 2 | [https://www.getambassador.io/blog/code-injection-on-linux-and-macos](https://www.getambassador.io/blog/code-injection-on-linux-and-macos) |
| Public | 3 | [https://www.goldsborough.me/c/low-level/kernel/2016/08/29/16-48-53-the\_-ld_preload-\_trick/](https://www.goldsborough.me/c/low-level/kernel/2016/08/29/16-48-53-the_-ld_preload-_trick/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4d0bd987-1430-4433-9b58-a71ba8798435` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-01-10` |
| Modified | `2025-01-10` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
