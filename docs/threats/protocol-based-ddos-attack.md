[Catalogue](../README.md) / [Threat vectors](README.md)

# Protocol based DDoS attack

*Threat vector · `threat::1.0` · version 1 · modified 2023-02-03 · TLP:CLEAR*

Threat actors may wish to cause business disruption, media/public attention, or to use the pretense of business disruption to disguise other activities. Any DDoS attack should always be followed up with other DFIR activities to determine if the attack was meant to distract from something else. DDoS can distract by pulling attention away, or even by spooling out log files so that relevant entries are overwritten.

| Property | Value |
| --- | --- |
| Criticality | Emergency |
| Severity | Significant incident |
| Kill chain | Impact |
| Surface | AWS, Azure, Web Servers::Apache HTTP, Atlassian::Confluence, Atlassian::Jira, Microsoft::SharePoint, Database Management::MySQL, Routers, Web Servers::NGINX, Microsoft::Outlook, Database Management::PostgreSQL, Application Layer::HTTP, Serverless, Remote Access, Web Servers |
| Actors | [Enterprise] APT28, APT28 |
| ATT&CK | [`T1498.001`](https://attack.mitre.org/techniques/T1498/001) Network Denial of Service: Direct Network Flood |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Emergency**. An Emergency priority incident poses an imminent threat to the provision of wide-scale critical infrastructure services, national government stability, or human lives.

**Terrain:** Anything with Internet connectivity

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
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Operating costs<br>Reputational Damages | Business disruption<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Denial of Service | Threat action attempting to deny access to valid users, such as by making a web server temporarily unavailable or unusable. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Impact | Techniques aimed at manipulating, interrupting or destroying the target system or data. |

## Surface

| Surface | Description |
| --- | --- |
| AWS | Amazon Web Services cloud platform |
| Azure | Microsoft Azure cloud platform |
| Web Servers::Apache HTTP | Apache HTTP Server |
| Atlassian::Confluence | Atlassian Confluence team wiki and documentation |
| Atlassian::Jira | Atlassian Jira issue and project tracking |
| Microsoft::SharePoint | Microsoft SharePoint document management and collaboration |
| Database Management::MySQL | MySQL relational database |
| Routers | Network routers |
| Web Servers::NGINX | NGINX web server and reverse proxy |
| Microsoft::Outlook | Microsoft Outlook email client |
| Database Management::PostgreSQL | PostgreSQL open-source relational database |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |
| Remote Access | Remote access solutions (non-VPN) |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1498.001`](https://attack.mitre.org/techniques/T1498/001) | Network Denial of Service: Direct Network Flood | Impact | *No rule* | Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.imperva.com/learn/ddos/ddos-attacks/](https://www.imperva.com/learn/ddos/ddos-attacks/) |
| Public | 2 | [https://www.akamai.com/learn/what-are-syn-flood-ddos-attacks](https://www.akamai.com/learn/what-are-syn-flood-ddos-attacks) |
| Public | 3 | [https://www.f5.com/labs/learning-center/what-is-a-distributed-denial-of-service-attack](https://www.f5.com/labs/learning-center/what-is-a-distributed-denial-of-service-attack) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `bc5aed0c-a2d1-4406-9a47-0721f3753a3b` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2023-01-26` |
| Modified | `2023-02-03` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
