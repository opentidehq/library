[Catalogue](../README.md) / [Threat vectors](README.md)

# Illicit VPC peering requests

*Threat vector · `threat::1.0` · version 1 · modified 2022-11-21 · TLP:CLEAR*

Threat actors may attempt to gain initial access to EC AWS environments by
sending a malicious/illicit VPC peering request to EC VPC administrators.
If the VPC administrator approves the request, the adversary would see their 
network joined with the target, and be able to pivot there freely.

VPC peering requests could also be used in the data exfil stage by 
a threat actor using this method to send data out of an EC AWS account
that the threat actor controls

Virtual Private Clouds, or VPCs, is a logically isolated portion of 
networking that AWS assigns to clients. VPC peering is a feature that allows VPCs
living in different accounts to be joined in a common IP space, for example to 
allow different services to communicate to each others.

| Property | Value |
| --- | --- |
| Criticality | Low |
| Severity | Moderate incident |
| Kill chain | Social Engineering |
| Surface | AWS::Networking::VPC, Switches, Microsoft::System Center |
| ATT&CK | [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) Valid Accounts: Cloud Accounts<br>[`T1599`](https://attack.mitre.org/techniques/T1599) Network Boundary Bridging |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Low**. A Low priority incident is unlikely to affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The attacker needs to control an AWS account in order to send a VPC peering request. The AWS account controlled by the attacker may or may not
be inside the EC AWS PROD organization.

**Kill chain** (phase 4 of 18, stage Initial Foothold): … Weaponization → Delivery → **Social Engineering** → Exploitation → Persistence …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery"])
        kc4(["Social Engineering<br>this threat"])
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
    class kc4 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc4 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Data Breach<br>Business disruption<br>IP Loss<br>Monetary Loss<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Increased operating costs |
| Leverage | Infrastructure Compromise<br>Information Disclosure | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Social Engineering | Techniques aimed at the manipulation of people to perform unsafe actions. |

## Surface

| Surface | Description |
| --- | --- |
| AWS::Networking::VPC | Amazon Virtual Private Cloud |
| Switches | Network switches |
| Microsoft::System Center | Microsoft System Center enterprise management suite |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078.004`](https://attack.mitre.org/techniques/T1078/004) | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | *No rule* | Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1599`](https://attack.mitre.org/techniques/T1599) | Network Boundary Bridging | Defense Impairment | *No rule* | Adversaries may bridge network boundaries by compromising perimeter network devices or internal devices responsible for network segmentation. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://levelup.gitconnected.com/cloud-security-table-top-exercises-629d353c268e](https://levelup.gitconnected.com/cloud-security-table-top-exercises-629d353c268e) |
| Public | 2 | [https://docs.aws.amazon.com/vpc/latest/peering/what-is-vpc-peering.html](https://docs.aws.amazon.com/vpc/latest/peering/what-is-vpc-peering.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `cf14af27-ea36-4306-9134-8d9ccb69a617` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-11-21` |
| Modified | `2022-11-21` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
