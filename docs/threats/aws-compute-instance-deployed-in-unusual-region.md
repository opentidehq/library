[Catalogue](../README.md) / [Threat vectors](README.md)

# AWS Compute instance deployed in unusual region

*Threat vector · `threat::1.0` · version 1 · modified 2022-12-12 · TLP:CLEAR*

Certain threat actors will try to launch AWS compute instances 
(EC2, EKS, ECS) instances to achieve their objectives

One of the main vectors currently is to monetize access to 
privileged AWS credentials by deploying new compute instances of various types 
to mine cryptocurrencies. To hide their deployed instances, a threat actor 
may deploying the resources into unused regions, where they may go 
unnoticed.

Additionally threat actor may launch compute instances to act as staging 
platforms for serving malware for other campaigns.

It is expected that threat actors will potentially use compute instances 
for other purposes than the 2 listed above.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Localised incident |
| Kill chain | Impact |
| Surface | AWS::Compute::EC2, AWS::Compute::ECS, AWS::Compute::EKS |
| Actors | [Enterprise] TeamTNT, TeamTNT |
| ATT&CK | [`T1496`](https://attack.mitre.org/techniques/T1496) Resource Hijacking |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Attacker needs to control credentials required to deploy an EC2 instance,
or to deploy a compute resource of a type that runs on EC2.

**Kill chain** (phase 17 of 18, stage Action on Objectives): … Collection → Exfiltration → **Impact** → Objectives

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
        kc13(["Credential Access"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection"])
        kc16(["Exfiltration"])
        kc17(["Impact<br>this threat"])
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
    class kc17 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc17 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Operating costs<br>Asset and fraud<br>Legal and regulatory | Increased operating costs<br>Asset and fraud-related losses<br>Legal and regulatory costs |
| Leverage | Software installation<br>Infrastructure Compromise | Software installation or code modification<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| AWS::Compute::ECS | Amazon Elastic Container Service |
| AWS::Compute::EKS | Amazon Elastic Kubernetes Service |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] TeamTNT](https://attack.mitre.org/groups/G0139) | `att&ck::G0139` | att&ck | [TeamTNT](https://attack.mitre.org/groups/G0139) is a threat group that has primarily targeted cloud and containerized environments. |
| TeamTNT | `misp::27de6a09-844b-4dcb-9ff9-7292aad826ba` | misp | In early Febuary, 2021 TeamTNT launched a new campaign against Docker and Kubernetes environments. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1496`](https://attack.mitre.org/techniques/T1496) | Resource Hijacking | Impact | *No rule* | Adversaries may leverage the resources of co-opted systems to complete resource-intensive tasks, which may impact system and/or hosted service availability. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://levelup.gitconnected.com/cloud-security-table-top-exercises-629d353c268e](https://levelup.gitconnected.com/cloud-security-table-top-exercises-629d353c268e) |
| Public | 2 | [https://www.techradar.com/news/upgraded-crypto-mining-malware-now-steals-aws-credentials](https://www.techradar.com/news/upgraded-crypto-mining-malware-now-steals-aws-credentials) |
| Public | 3 | [https://cybersecurityworldconference.com/2022/01/13/threat-actors-abuse-public-cloud-services-to-spread-multiple-rats/](https://cybersecurityworldconference.com/2022/01/13/threat-actors-abuse-public-cloud-services-to-spread-multiple-rats/) |
| Public | 4 | [https://sysdig.com/blog/teamtnt-aws-credentials/](https://sysdig.com/blog/teamtnt-aws-credentials/) |
| Public | 5 | [https://lantern.splunk.com/Security/Use_Cases/Threat_Hunting/Detecting_suspicious_new_instances_in_your_AWS_EC2_environment](https://lantern.splunk.com/Security/Use_Cases/Threat_Hunting/Detecting_suspicious_new_instances_in_your_AWS_EC2_environment) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `1040ebd2-4659-4844-9238-95fa69a7e63c` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-12-12` |
| Modified | `2022-12-12` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
