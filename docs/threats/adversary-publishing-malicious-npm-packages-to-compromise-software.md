[Catalogue](../README.md) / [Threat vectors](README.md)

# Adversary publishing malicious NPM packages to compromise software

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-24 · TLP:CLEAR*

Threat actors use a technique which includes updating of NPM packages
with malicious code to deceive a developer or an end-user to download
and install them. This attack vector is used to steal profile and
system data from the developer's systems.    

In one of the threat actor's campaigns was observed that multiple
cryptocurrency-related packages are targeted, and the popular
country-currency-map package was downloaded thousands of times
a week. The malicious code is found in two heavily obfuscated
scripts, "/scripts/launch.js" and "/scripts/diagnostic-report.js,"
which execute upon the package installation ref [1].    

The threat actor steals the device's environment variables and sends
them to a remote host. The threat actor's groups are targeting environment
variables as they can contain API keys, database credentials, cloud
credentials, and encryption keys, which can be used for further attacks.

| Property | Value |
| --- | --- |
| Criticality | Low |
| Severity | Moderate incident |
| Kill chain | Exploitation |
| Surface | Industrial, Mobile, Windows, Linux, macOS, Windows::Desktop, Development, Customer Support, Application Layer::HTTP |
| Actors | TraderTraitor, Lazarus Group |
| ATT&CK | [`T1195`](https://attack.mitre.org/techniques/T1195) Supply Chain Compromise<br>[`T1082`](https://attack.mitre.org/techniques/T1082) System Information Discovery<br>[`T1546.016`](https://attack.mitre.org/techniques/T1546/016) Event Triggered Execution: Installer Packages<br>[`T1036`](https://attack.mitre.org/techniques/T1036) Masquerading |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Low**. A Low priority incident is unlikely to affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary publishing malicious NPM packages to compromise software.

**Kill chain** (phase 5 of 18, stage Initial Foothold): … Delivery → Social Engineering → **Exploitation** → Persistence → Defense Evasion …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>Axios npm supply chain<br>compromise +1"])
        kc4(["Social Engineering"])
        kc5(["Exploitation<br>this threat"])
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
    class kc5 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc5 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc3 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Identity Theft<br>Impairement<br>Lose Capabilities | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Infrastructure Compromise<br>Information Disclosure<br>Tampering | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Industrial | Industrial control systems, operational technology and automation protocols |
| Mobile | Mobile operating systems (Android, iOS) |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Development | Software development tools and platforms |
| Customer Support | Customer support and helpdesk platforms |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| TraderTraitor | `misp::825abfd9-7238-4438-a9e7-c08791f4df4e` | misp | TraderTraitor targets blockchain companies through spear-phishing messages. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1195`](https://attack.mitre.org/techniques/T1195) | Supply Chain Compromise | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate products or product delivery mechanisms prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1546.016`](https://attack.mitre.org/techniques/T1546/016) | Event Triggered Execution: Installer Packages | Persistence, Privilege Escalation | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may establish persistence and elevate privileges by using an installer to trigger the execution of malicious content. |
| [`T1036`](https://attack.mitre.org/techniques/T1036) | Masquerading | Stealth | *No rule* | Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. |
| [`T1082`](https://attack.mitre.org/techniques/T1082) | System Information Discovery | Discovery | *No rule* | An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Adversary publishing malicious NPM packages to compromise software
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Delivery"]
        thr2{{"Axios npm supply chain<br>compromise"}}
        thr3{{"Shai-Hulud npm and PyPI<br>supply chain compromise"}}
    end
    subgraph lane2["Exploitation"]
        thr1{{"Adversary publishing<br>malicious NPM packages to<br>compromise software"}}
    end
    thr4{{"Legitimate software<br>dependency injected with<br>malicious code"}}
    thr1 ==>|"implemented"| thr2
    thr1 ==>|"implemented"| thr3
    thr4 ==>|"implemented"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [Legitimate software dependency injected with malicious code](legitimate-software-dependency-injected-with-malicious-code.md) | atomicity | Threat actors use a technique to mimic legitimate software packages in order to mislead the developers in downloading and infecting their systems. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.bleepingcomputer.com/news/security/infostealer-campaign-compromises-10-npm-packages-targets-devs/](https://www.bleepingcomputer.com/news/security/infostealer-campaign-compromises-10-npm-packages-targets-devs/) |
| Public | 2 | [https://github.blog/security/vulnerability-research/security-alert-social-engineering-campaign-targets-technology-industry-employees/#indicators](https://github.blog/security/vulnerability-research/security-alert-social-engineering-campaign-targets-technology-industry-employees/#indicators) |
| Public | 3 | [https://www.sonatype.com/blog/multiple-crypto-packages-hijacked-turned-into-info-stealers](https://www.sonatype.com/blog/multiple-crypto-packages-hijacked-turned-into-info-stealers) |
| Public | 4 | [https://www.reversinglabs.com/blog/malicious-npm-patch-delivers-reverse-shell](https://www.reversinglabs.com/blog/malicious-npm-patch-delivers-reverse-shell) |
| Public | 5 | [https://www.crowdstrike.com/en-us/blog/crowdstrike-customers-protected-from-compromised-npm-package-in-supply-chain-attack/](https://www.crowdstrike.com/en-us/blog/crowdstrike-customers-protected-from-compromised-npm-package-in-supply-chain-attack/) |
| Public | 6 | [https://thehackernews.com/2025/04/malicious-npm-package-targets-atomic.html](https://thehackernews.com/2025/04/malicious-npm-package-targets-atomic.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d24f2b4a-80fc-4ee7-9293-3f6e9e3bbbe4` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-09` |
| Modified | `2025-04-24` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
