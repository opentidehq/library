[Catalogue](../README.md) / [Threat vectors](README.md)

# Non-Approved container image deployed to run cryptominer

*Threat vector · `threat::1.0` · version 1 · modified 2022-06-29 · TLP:CLEAR*

A threat actor can gain access to deployment workflows and pipelines and can then abuse acquired access to deploy images of their own choosing to deploy a cryptominer either directly via a malicious image, or by deploying a clean image first and then a cryptominer and C2 Infrastructure

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Impact |
| Surface | AWS::Compute::EC2, AWS::Compute::EKS, AWS::Compute::ECS, AWS::Compute::Fargate, Azure::Compute::Kubernetes Service, Orchestration::Kubernetes, IBM Cloud, OCI::Container Engine, Development::CI/CD, Remote Access |
| Actors | [Enterprise] TeamTNT, TeamTNT |
| ATT&CK | [`T1610`](https://attack.mitre.org/techniques/T1610) Deploy Container<br>[`T1525`](https://attack.mitre.org/techniques/T1525) Implant Internal Image<br>[`T1496`](https://attack.mitre.org/techniques/T1496) Resource Hijacking |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Running container clusters running in cloud, private cloud or in Enterprise Data Centre environments, potentially connected via a Continuous deployment tool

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
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Asset and fraud<br>Operating costs<br>Impairement | Asset and fraud-related losses<br>Increased operating costs<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Infrastructure Compromise<br>Dwelling<br>Software installation | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Software installation or code modification |
| Viability | Environment dependent | Depends |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| AWS::Compute::EKS | Amazon Elastic Kubernetes Service |
| AWS::Compute::ECS | Amazon Elastic Container Service |
| AWS::Compute::Fargate | AWS Fargate serverless compute for containers |
| Azure::Compute::Kubernetes Service | Azure Kubernetes Service (AKS) |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| IBM Cloud | IBM Cloud platform |
| OCI::Container Engine | Oracle Container Engine for Kubernetes (OKE) |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Remote Access | Remote access solutions (non-VPN) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] TeamTNT](https://attack.mitre.org/groups/G0139) | `att&ck::G0139` | att&ck | [TeamTNT](https://attack.mitre.org/groups/G0139) is a threat group that has primarily targeted cloud and containerized environments. |
| TeamTNT | `misp::27de6a09-844b-4dcb-9ff9-7292aad826ba` | misp | In early Febuary, 2021 TeamTNT launched a new campaign against Docker and Kubernetes environments. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1610`](https://attack.mitre.org/techniques/T1610) | Deploy Container | Execution | *No rule* | Adversaries may deploy a container into an environment to facilitate execution or evade defenses. |
| [`T1525`](https://attack.mitre.org/techniques/T1525) | Implant Internal Image | Persistence | *No rule* | Adversaries may implant cloud or container images with malicious code to establish persistence after gaining access to an environment. |
| [`T1496`](https://attack.mitre.org/techniques/T1496) | Resource Hijacking | Impact | *No rule* | Adversaries may leverage the resources of co-opted systems to complete resource-intensive tasks, which may impact system and/or hosted service availability. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.securityweek.com/threat-actors-target-kubernetes-clusters-argo-workflows](https://www.securityweek.com/threat-actors-target-kubernetes-clusters-argo-workflows) |
| Public | 2 | [https://kubernetes.io/blog/2016/08/security-best-practices-kubernetes-deployment/](https://kubernetes.io/blog/2016/08/security-best-practices-kubernetes-deployment/) |
| Public | 3 | [https://www.stackrox.io/blog/kubernetes-security-101/](https://www.stackrox.io/blog/kubernetes-security-101/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `eca91e9a-616f-4439-ac03-5d0ecc2266df` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-06-29` |
| Modified | `2022-06-29` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
