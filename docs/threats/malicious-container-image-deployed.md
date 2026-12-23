[Catalogue](../README.md) / [Threat vectors](README.md)

# Malicious container image deployed

*Threat vector · `threat::1.0` · version 1 · modified 2025-10-01 · TLP:CLEAR*

Threat actors plant malicious code into container images which 
execute in target environment. This vector is used to perform 
cryptominning activities and as a persistence technique.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Delivery |
| Surface | AWS, Azure, Container Runtime::Docker, Orchestration::Kubernetes, Linux, Development::CI/CD, Code Repositories |
| ATT&CK | [`T1525`](https://attack.mitre.org/techniques/T1525) Implant Internal Image<br>[`T1204.003`](https://attack.mitre.org/techniques/T1204/003) User Execution: Malicious Image |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The adversary need to be able to inject malicious code into
container image which will be deployed in target environment. 
This can be achieved by putting malicious image into public 
registry and tricking developer into using it, getting access
into internal CI/CD pipeline, uploading modified image into 
internal registry or running the image directly 
on compromised host.

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance<br>Azure - Gather Role<br>Information +3"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
        kc4(["Social Engineering"])
        kc5(["Exploitation"])
        kc6(["Persistence<br>Persistence with Azure<br>Automanage Machine<br>Configuration +2"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control<br>Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Cloud IAM role assumption<br>+3"])
        kc12(["Execution<br>Azure - Virtual Machine<br>Scripting +2"])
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
    class kc3 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc3 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc1,kc6,kc8,kc11,kc12,kc13,kc14,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Business disruption<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Increased operating costs |
| Leverage | Dwelling<br>Elevation of privilege<br>Infrastructure Compromise<br>Software installation | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Software installation or code modification |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| AWS | Amazon Web Services cloud platform |
| Azure | Microsoft Azure cloud platform |
| Container Runtime::Docker | Docker Engine container runtime |
| Orchestration::Kubernetes | Kubernetes container orchestration platform |
| Linux | Linux-based operating systems (all distributions) |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Code Repositories | Source code hosting and version control platforms |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1204.003`](https://attack.mitre.org/techniques/T1204/003) | User Execution: Malicious Image | Execution | *No rule* | Adversaries may rely on a user running a malicious image to facilitate execution. |
| [`T1525`](https://attack.mitre.org/techniques/T1525) | Implant Internal Image | Persistence | *No rule* | Adversaries may implant cloud or container images with malicious code to establish persistence after gaining access to an environment. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Malicious container image deployed
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Reconnaissance"]
        thr6{{"Azure - Gather Role<br>Information"}}
        thr7{{"Azure - Gather Resource<br>Data"}}
        thr24{{"Azure - Gather Application<br>Information"}}
        thr25{{"Data collection using<br>SharpHound, SoapHound,<br>Bloodhound and Azurehound"}}
    end
    subgraph lane2["Delivery"]
        thr1{{"Malicious container image<br>deployed"}}
        thr27{{"Spearphishing Link"}}
        thr28{{"Spearphishing Attachment"}}
    end
    subgraph lane3["Persistence"]
        thr4{{"Persistence with Azure<br>Automanage Machine<br>Configuration"}}
        thr13{{"Azure - App registration<br>persistence"}}
        thr20{{"Persistence through<br>automation runbooks in<br>Azure"}}
    end
    subgraph lane4["Command & Control"]
        thr17{{"Azure - Lateral movement<br>abusing Cross-Tenant<br>Synchronization"}}
    end
    subgraph lane5["Privilege Escalation"]
        thr10{{"Cloud IAM role assumption"}}
        thr12{{"Azure AD Connect abuse"}}
        thr22{{"Azure app registration -<br>privilege escalation"}}
        thr23{{"Azure - Principal<br>Impersonation"}}
    end
    subgraph lane6["Execution"]
        thr2{{"Azure - Virtual Machine<br>Scripting"}}
        thr3{{"Code execution via custom<br>script extensions in Azure"}}
        thr14{{"Changes to Azure<br>infrastructure deployed<br>through Azure CLI"}}
    end
    subgraph lane7["Credential Access"]
        thr8{{"Azure - Valid Credentials"}}
        thr11{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr15{{"Ghost logins attempts"}}
        thr21{{"MFA Bypass Techniques"}}
    end
    subgraph lane8["Lateral Movement"]
        thr9{{"Addition of credentials to<br>OAuth applications and<br>service principals"}}
        thr26{{"Externally controlled<br>Azure credentials added to<br>an Enterprise app or its<br>SPN"}}
        thr29{{"Azure - Modify federation<br>trust to accept externally<br>signed tokens"}}
    end
    subgraph lane9["Collection"]
        thr16{{"Azure - Hijack Entra ID<br>Applications"}}
        thr19{{"Perform Microsoft Entra ID<br>connectors MITM attack"}}
    end
    thr5{{"Collecting sensitive<br>information via custom<br>script extensions"}}
    thr18{{"MS 365 admin compromised<br>account"}}
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr2 -->|"precedes"| thr5
    thr6 -->|"precedes"| thr2
    thr7 -->|"precedes"| thr2
    thr8 -->|"precedes"| thr2
    thr6 -->|"precedes"| thr9
    thr6 -->|"precedes"| thr3
    thr6 -->|"precedes"| thr10
    thr3 -.->|"enabled"| thr6
    thr3 -.->|"enabled"| thr8
    thr8 -->|"precedes"| thr9
    thr8 -->|"precedes"| thr11
    thr8 -->|"precedes"| thr12
    thr8 -->|"precedes"| thr13
    thr8 -->|"precedes"| thr14
    thr8 -->|"precedes"| thr15
    thr8 -->|"precedes"| thr16
    thr8 -->|"precedes"| thr17
    thr8 -->|"precedes"| thr18
    thr8 -->|"precedes"| thr19
    thr8 -->|"precedes"| thr20
    thr8 -->|"precedes"| thr4
    thr21 ==>|"implemented"| thr11
    thr12 -.->|"enabled"| thr8
    thr22 -->|"precedes"| thr13
    thr22 -.->|"enabled"| thr23
    thr22 -.->|"enabled"| thr8
    thr22 -.->|"enabled"| thr24
    thr23 -->|"precedes"| thr8
    thr23 -->|"precedes"| thr24
    thr21 ==>|"implemented"| thr15
    thr24 -.->|"enabled"| thr6
    thr24 -.->|"enabled"| thr25
    thr26 -.->|"enabled"| thr24
    thr27 -->|"precedes"| thr25
    thr28 -->|"precedes"| thr25
    thr11 -->|"precedes"| thr7
    thr29 -->|"precedes"| thr7
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15,thr16,thr17,thr18,thr19,thr20,thr21,thr22,thr23,thr24,thr25,thr26,thr27,thr28,thr29 threat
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
| Public | 1 | [https://blog.aquasec.com/supply-chain-threats-using-container-images](https://blog.aquasec.com/supply-chain-threats-using-container-images) |
| Public | 2 | [https://github.com/cncf/tag-security/blob/main/supply-chain-security/supply-chain-security-paper/CNCF_SSCP_v1.pdf](https://github.com/cncf/tag-security/blob/main/supply-chain-security/supply-chain-security-paper/CNCF_SSCP_v1.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `8934c19a-954b-4dce-8081-0a6acca599f6` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-07-04` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
