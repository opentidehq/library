[Catalogue](../README.md) / [Threat vectors](README.md)

# Usage of CrackMapExec module Masky on compromised endpoint

*Threat vector · `threat::1.0` · version 1 · modified 2022-10-28 · TLP:CLEAR*

CrackMapExec is a post-compromise tool that contains a number of
modules and functionalities that allow red teams, pentesters and
threat actors to perform post-compromise actions. Detecting
both the presence of the tool itself, plus the usage of the tool
is an important baseline security detection.

Masky is a python library providing an alternative way to remotely
dump domain users’ credentials thanks to an ADCS. A 
command line tool has been built on top of this library in order to
easily harvest PFX, NT hashes and TGT on a larger 
scope.

This tool does not exploit any new vulnerability and does not work by
dumping the LSASS process memory. Indeed, it 
only takes advantage of legitimate Windows and Active Directory features
(token impersonation, certificate 
authentication via kerberos and NT hashes retrieval via PKINIT).

Masky is a new module, which in certain ways is less noisy than
dumping LSASS, but if AD CS CAs have auditing enabled, will be
very noisy and detectable.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Linux, Azure::Compute::Virtual Machines, Windows::Desktop |
| ATT&CK | [`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** On a compromised Windows or Linux variant endpoint, Masky can be used to collect the NT hash for all connected users

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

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
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access<br>this threat"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement<br>Business disruption<br>Competitive disadvantage<br>Data Breach<br>Reputational Damages<br>Legal and regulatory<br>Monetary Loss<br>Nuisance | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Business disruption<br>Loss of competitive advantage<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Legal and regulatory costs<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Elevation of privilege<br>Spoofing | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://z4ksec.github.io/posts/masky-release-v0.0.3/#detection-vectors](https://z4ksec.github.io/posts/masky-release-v0.0.3/#detection-vectors) |
| Public | 2 | [https://twitter.com/mpgn_x64/status/1584863925744521216](https://twitter.com/mpgn_x64/status/1584863925744521216) |
| Public | 3 | [https://github.com/Porchetta-Industries/CrackMapExec](https://github.com/Porchetta-Industries/CrackMapExec) |
| Public | 4 | [https://github.com/maaaaz/CrackMapExecWin](https://github.com/maaaaz/CrackMapExecWin) |
| Public | 5 | [https://wiki.porchetta.industries/](https://wiki.porchetta.industries/) |
| Public | 6 | [https://attack.mitre.org/software/S0488/](https://attack.mitre.org/software/S0488/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `9d4658ad-d4d5-4f3c-990f-bb486edd47f4` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-10-28` |
| Modified | `2022-10-28` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
