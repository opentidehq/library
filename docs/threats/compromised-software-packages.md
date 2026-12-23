[Catalogue](../README.md) / [Threat vectors](README.md)

# Compromised software packages

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-22 · TLP:CLEAR*

Compromised software packages in a supply chain attack refer to the
intentional or unintentional inclusion of malicious code or vulnerabilities
in software components, libraries, or dependencies that are used by multiple
organizations or products. This type of attack targets the software supply
chain, which includes all the organizations, people, and processes involved
in designing, developing, testing, building, delivering, and maintaining
software.

### Types of compromised software packages

- Malicious libraries or dependencies: Open-source or third-party libraries
that contain malicious code, which can be used to steal sensitive data,
disrupt operations, or create backdoors.
- Tampered software updates: Legitimate software updates that have been
compromised by an attacker, allowing them to inject malware or backdoors
into the updated software.
- Infected software components: Software components, such as DLLs or
executables, that contain malware or vulnerabilities, which can be
used to compromise the entire system.
- Fake or counterfeit software: Software that is intentionally designed
to mimic legitimate software, but contains malware or vulnerabilities.
- Typosquatting attacks: This type of approach includes a small changes
in the name of the software packages. In this way is very difficult to
recognise a malicious from a legitimate software package for installation.
The packages with names similar to legitimate ones could be deceiving and
easily lure the victim to download and use them. 

### Dependency poisoning 

Threat actors can add intentional vulnerabilities to open-source libraries
by exploiting their accessibility. Such example is typosquatting attacks
in which an adversary uploads malicious packages with names similar to
popular NPM or PyPI libraries to trick developers into downloading
the wrong one. Threat actors can also inject malicious code into trusted
libraries,for example: Log4j, NPM, or PyPI, compromising thousands of
applications that rely on them. This type of attack, often referred
to as “supply chain poisoning,” can have a massive impactful
consequences. ref [2].  

It's recommended a security officer to establish robust policies for
evaluating, approving, and managing open-source libraries. This includes
selecting packages from trusted sources and monitoring their activity.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Highly significant incident |
| Kill chain | Exploitation |
| Surface | Industrial IoT::IoT Gateways, Windows, macOS, Linux, Development::CI/CD, Development, Windows::Desktop |
| Actors | UNC2452, APT29, [Enterprise] APT29, [Enterprise] HAFNIUM, HAFNIUM, [Enterprise] menuPass, APT10, [Enterprise] Ke3chang, APT15, [Enterprise] Lazarus Group, Lazarus Group |
| ATT&CK | [`T1546.016`](https://attack.mitre.org/techniques/T1546/016) Event Triggered Execution: Installer Packages<br>[`T1195`](https://attack.mitre.org/techniques/T1195) Supply Chain Compromise |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor can use vulnerabilities in the function and appearance
of software malicious dev packages to entice a developer to install them.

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
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Highly significant incident | A cyber attack which has a serious impact on central government, (inter)national essential services, a large proportion of the (inter)national population, or the (inter)national economy. |
| Impact | Business disruption<br>Impairement<br>Lose Capabilities | Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Information Disclosure<br>Infrastructure Compromise<br>Elevation of privilege<br>Tampering | Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Industrial IoT::IoT Gateways | Industrial IoT edge gateways |
| Windows | Microsoft Windows operating systems (all versions) |
| macOS | Apple macOS operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Development | Software development tools and platforms |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| APT29 | `misp::b2056ff0-00b9-482e-b11c-c771daa5f28a` | misp | A 2015 report by F-Secure describe APT29 as: 'The Dukes are a well-resourced, highly dedicated and organized cyberespionage group that we believe has been working for the Russian Federation since at least 2008 to collect intelligence in… |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| [[Enterprise] HAFNIUM](https://attack.mitre.org/groups/G0125)<br>*also Operation Exchange Marauder, Silk Typhoon* | `att&ck::G0125` | att&ck | [HAFNIUM](https://attack.mitre.org/groups/G0125) is a likely state-sponsored cyber espionage group operating out of China that has been active since at least January 2021. |
| HAFNIUM | `misp::4f05d6c1-3fc1-4567-91cd-dd4637cc38b5` | misp | HAFNIUM primarily targets entities in the United States across a number of industry sectors, including infectious disease researchers, law firms, higher education institutions, defense contractors, policy think tanks, and NGOs. |
| [[Enterprise] menuPass](https://attack.mitre.org/groups/G0045)<br>*also Cicada, POTASSIUM, Stone Panda, APT10 and 4 more* | `att&ck::G0045` | att&ck | [menuPass](https://attack.mitre.org/groups/G0045) is a threat group that has been active since at least 2006. |
| APT10 | `misp::56b37b05-72e7-4a89-ba8a-61ce45269a8c` | misp | menuPass is a threat group that has been active since at least 2006. |
| [[Enterprise] Ke3chang](https://attack.mitre.org/groups/G0004)<br>*also APT15, Mirage, Vixen Panda, GREF and 4 more* | `att&ck::G0004` | att&ck | [Ke3chang](https://attack.mitre.org/groups/G0004) is a threat group attributed to actors operating out of China. |
| APT15 | `misp::3501fbf2-098f-47e7-be6a-6b0ff5742ce8` | misp | This threat actor uses phishing techniques to compromise the networks of foreign ministries of European countries for espionage purposes. |
| [[Enterprise] Lazarus Group](https://attack.mitre.org/groups/G0032)<br>*also Labyrinth Chollima, HIDDEN COBRA, Guardians of Peace, ZINC and 2 more* | `att&ck::G0032` | att&ck | [Lazarus Group](https://attack.mitre.org/groups/G0032) is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB). |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1195`](https://attack.mitre.org/techniques/T1195) | Supply Chain Compromise | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate products or product delivery mechanisms prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1546.016`](https://attack.mitre.org/techniques/T1546/016) | Event Triggered Execution: Installer Packages | Persistence, Privilege Escalation | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may establish persistence and elevate privileges by using an installer to trigger the execution of malicious content. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Compromised software packages
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr1{{"Compromised software<br>packages"}}
        thr2{{"Malicious Software<br>Dependencies Faking Known<br>Packages"}}
    end
    thr2 ==>|"implemented"| thr1
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `implements` | [Malicious Software Dependencies Faking Known Packages](malicious-software-dependencies-faking-known-packages.md) | atomicity | Threat actors use a technique to mimic legitimate software packages in order to mislead the developers in downloading and infecting their systems. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://cycode.com/blog/software-supply-chain-risks/](https://cycode.com/blog/software-supply-chain-risks/) |
| Public | 2 | [https://www.balbix.com/insights/what-are-software-supply-chain-vulnerabilities-understanding-the-risks-how-to-mitigate-them/](https://www.balbix.com/insights/what-are-software-supply-chain-vulnerabilities-understanding-the-risks-how-to-mitigate-them/) |
| Public | 3 | [https://secureframe.com/blog/software-supply-chain-security](https://secureframe.com/blog/software-supply-chain-security) |
| Public | 4 | [https://www.bleepingcomputer.com/news/security/infostealer-campaign-compromises-10-npm-packages-targets-devs/](https://www.bleepingcomputer.com/news/security/infostealer-campaign-compromises-10-npm-packages-targets-devs/) |
| Public | 5 | [https://www.reversinglabs.com/blog/malicious-npm-patch-delivers-reverse-shell](https://www.reversinglabs.com/blog/malicious-npm-patch-delivers-reverse-shell) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `1c1c9665-a30e-479b-bd80-1afb7b53ac83` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-15` |
| Modified | `2025-04-22` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
