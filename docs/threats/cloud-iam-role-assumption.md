[Catalogue](../README.md) / [Threat vectors](README.md)

# Cloud IAM role assumption

*Threat vector · `threat::1.0` · version 2 · modified 2025-01-01 · TLP:CLEAR*

Once adversaries gained a set of creentials, they will
try to discover and leverage identity policies to increase their
control over the infrastructure. This is especially the case for
instance credentials, which can be stolen through exploitation.

Changing roles will allow the adversary to assume a
more powerful role, escalate privileges and eventually move further
in the cloud to achieve objectives. This can be particularly
impactful if cross account roles are leveraged.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Substantial incident |
| Kill chain | Privilege Escalation |
| Surface | AWS::Security::IAM, Azure::Security::Entra ID, Container Runtime::Docker, Azure::Compute::Virtual Machines |
| Actors | [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1098.003`](https://attack.mitre.org/techniques/T1098/003) Account Manipulation: Additional Cloud Roles |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Adversaries will have already compromised some cloud credentials,
and now aim at escalating privileges while moving laterally.
The credentials they gained access to also must have sufficient
privileges to allow role assumption.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Spearphishing Link +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Azure - App registration<br>persistence +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>this threat"])
        kc12(["Execution<br>Code execution via custom<br>script extensions in Azure<br>+2"])
        kc13(["Credential Access<br>Azure - Valid Credentials<br>+3"])
        kc14(["Lateral Movement<br>Addition of credentials to<br>OAuth applications and<br>service principals +2"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Azure - Hijack Entra ID<br>Applications +1"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc3,kc6,kc8,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach | Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Modify privileges | Modify privileges or permissions |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| AWS::Security::IAM | AWS Identity and Access Management |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Container Runtime::Docker | Docker Engine container runtime |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098.003`](https://attack.mitre.org/techniques/T1098/003) | Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation | *No rule* | An adversary may add additional roles or permissions to an adversary-controlled cloud account to maintain persistent access to a tenant. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Cloud IAM role assumption
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr2{{"Azure - Gather Role<br>Information"}}
        thr7{{"Azure - Gather Resource<br>Data"}}
        thr23{{"Azure - Gather Application<br>Information"}}
        thr24{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr26{{"Spearphishing Link"}}
        thr27{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr11{{"Azure - App registration<br>persistence"}}
        thr18{{"Persistence through<br>automation runbooks in<br>Azure"}}
        thr19{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
    end
    subgraph lane4["Command & Control"]
        thr15{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr1{{"Cloud IAM role assumption"}}
        thr5{{"Azure - Privileged<br>Identity Management Role"}}
        thr10{{"Azure AD Connect abuse"}}
        thr21{{"Azure app registration -<br>privilege escalation"}}
        thr22{{"Azure - Principal<br>Impersonation"}}
    end
    subgraph lane6["Execution"]
        thr4{{"Code execution via custom<br>script extensions in Azure"}}
        thr6{{"Scheduled task creation<br>using Azure CloudShell"}}
        thr12{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr9{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr13{{"Ghost logins attempts"}}
        thr20{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr3{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr25{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr28{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr14{{"Azure - Hijack Entra ID<br>Applications"}}
        thr17{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr16{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr5 -->|"precedes"| thr1
    thr5 -->|"precedes"| thr6
    thr2 -->|"precedes"| thr5
    thr7 -->|"precedes"| thr5
    thr4 -.->|"enabled"| thr2
    thr4 -.->|"enabled"| thr8
    thr8 -->|"precedes"| thr3
    thr8 -->|"precedes"| thr9
    thr8 -->|"precedes"| thr10
    thr8 -->|"precedes"| thr11
    thr8 -->|"precedes"| thr12
    thr8 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr14
    thr8 -->|"precedes"| thr15
    thr8 -->|"precedes"| thr16
    thr8 -->|"precedes"| thr17
    thr8 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr19
    thr20 ==>|"implemented"| thr9
    thr10 -.->|"enabled"| thr8
    thr21 -->|"precedes"| thr11
    thr21 -.->|"enabled"| thr22
    thr21 -.->|"enabled"| thr8
    thr21 -.->|"enabled"| thr23
    thr22 -->|"precedes"| thr8
    thr22 -->|"precedes"| thr23
    thr20 ==>|"implemented"| thr13
    thr23 -.->|"enabled"| thr2
    thr23 -.->|"enabled"| thr24
    thr25 -.->|"enabled"| thr23
    thr26 -->|"precedes"| thr24
    thr27 -->|"precedes"| thr24
    thr9 -->|"precedes"| thr7
    thr28 -->|"precedes"| thr7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane8 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane9 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://sysdig.com/blog/lateral-movement-cloud-containers/#:\~:text=Lateral%20movement%20is%20a%20growing,serve%20as%20an%20entry%20point.](https://sysdig.com/blog/lateral-movement-cloud-containers/#:~:text=Lateral%20movement%20is%20a%20growing,serve%20as%20an%20entry%20point.) |
| Public | 2 | [https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamattachrolepolicy](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamattachrolepolicy) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `f1dc4341-eb45-4d07-8075-b1a6b227cc76` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-05-19` |
| Modified | `2025-01-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
