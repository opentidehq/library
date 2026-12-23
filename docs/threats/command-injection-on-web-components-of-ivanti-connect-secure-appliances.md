[Catalogue](../README.md) / [Threat vectors](README.md)

# Command injection on web components of Ivanti Connect Secure appliances

*Threat vector · `threat::1.0` · version 3 · modified 2024-04-18 · TLP:CLEAR*

Attackers may manage to inject commands to an Ivanti Connect Secure 
appliance (that provide remote VPN access to corporate 
infrastructures) either with valid credentials for vulnerable 
authenticated endpoints or exploiting a vulnerability to bypass 
authentication.  

These vulnerabilities are identified as CVE-2024-21888 and 
CVE-2024-21893. CVE-2024-21893 have been exploited in the wild chained 
with CVE-2024-21887 and can lead to remote adversaries to execute 
arbitrary commands on targeted gateways.

In addition to the list of LOLbins see [3], following commands were 
used in the ICS attack is the following:
- aria2c
- at
- cat 
- check_ssl_cert
- crash
- crontab
- echo
- mount
- nohup
- pidstat
- sed
- split
- sysctl
- tcpdump
- wireshark
- tshark

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Highly significant incident |
| Kill chain | Exploitation |
| Surface | Embedded, Remote Access, VPN |
| Actors | Gelsemium |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Attacker need remote access to an Ivanti Connect Secure appliance vulnerable to command injection

**Kill chain** (phase 5 of 18, stage Initial Foothold): … Delivery → Social Engineering → **Exploitation** → Persistence → Defense Evasion …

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
        kc5(["Exploitation<br>this threat"])
        kc6(["Persistence<br>Web Shell Attacks"])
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
    class kc5 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc5 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Business disruption<br>Operating costs<br>Reputational Damages<br>Data Breach | Business disruption<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Infrastructure Compromise<br>Elevation of privilege<br>Log tampering<br>Modify configuration<br>Tampering<br>New Accounts | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Log tampering or modification<br>Modify configuration or services<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Ability to create new arbitrary user accounts. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Embedded | Embedded and real-time operating systems |
| Remote Access | Remote access solutions (non-VPN) |
| VPN | Virtual Private Network solutions and tunnelling protocols |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| Gelsemium | `misp::2dd31182-bae1-48ed-8bb3-805a3df89783` | misp | The Gelsemium group has been active since at least 2014 and was described in the past by a few security companies. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Command injection on web components of Ivanti Connect Secure appliances
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr1{{"Command injection on web<br>components of Ivanti<br>Connect Secure appliances"}}
        thr2{{"authentication bypass on<br>Ivanti Connect Secure<br>appliances"}}
    end
    subgraph lane2["Persistence"]
        thr3{{"Web Shell Attacks"}}
    end
    thr1 <-.->|"synergize"| thr2
    thr3 -.->|"enabled"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `synergize` | [authentication bypass on Ivanti Connect Secure appliances](authentication-bypass-on-ivanti-connect-secure-appliances.md) | support | upon successful authentication bypass, attackers attempt to inject commands |
| `enabling` | [Web Shell Attacks](web-shell-attacks.md) | support | attacker can drop web shell to add file or replace legit ones |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.volexity.com/blog/2024/01/10/active-exploitation-of-two-zero-day-vulnerabilities-in-ivanti-connect-secure-vpn/](https://www.volexity.com/blog/2024/01/10/active-exploitation-of-two-zero-day-vulnerabilities-in-ivanti-connect-secure-vpn/) |
| Public | 2 | [https://cert.europa.eu/publications/security-advisories/2024-004/](https://cert.europa.eu/publications/security-advisories/2024-004/) |
| Public | 3 | [https://lolbas-project.github.io/#](https://lolbas-project.github.io/#) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `4b1c47ee-f45a-4b89-98e7-e943bcd5dd19` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2024-01-15` |
| Modified | `2024-04-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
