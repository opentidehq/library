[Catalogue](../README.md) / [Threat vectors](README.md)

# Legitimate software dependency injected with malicious code

*Threat vector · `threat::1.0` · version 1 · modified 2025-04-23 · TLP:CLEAR*

Legitimate software dependency injected with malicious code refers
to a type of attack where an adversary compromises a legitimate software
dependency, such as a library or framework, by injecting malicious code
into it.  

The compromise of a legitimate package may occur when an attacker
manipulates trusted open-source components by injecting malicious payload.
This is achieved through variety of methods, for example, hijacking the
credentials of project maintainers or exploiting weaknesses in distribution
platforms. Since organizations and developers rely heavily on open-source
software, a compromised package can lead to malicious code being executed
on end-user systems or within the software development pipeline itself
ref [1].    

### Examples for use cases

- An adversary compromises a popular open-source library by injecting
malicious code into it. Examples for open-source libraries could be: NPM
packages, JavaScript frameworks - React, Angular, Vue.js, PyPI packages, 
Python frameworks, Java libraries, Git repositories and others ref [2].
When a developer uses this library in their software, the malicious code
is executed, allowing the adversary to gain unauthorized access.  
- A software vendor's build-in process is compromised, allowing an
adversary to inject malicious code into the software's dependencies.
When the software is installed and run, the malicious code is executed,
compromising the user's system.    
### Possible malicious software infection methods
For more information review ref [3]
- Typosquatting - The threat actor uses subtle typographical errors in
the malicious package name to resemble a popular package, often going
unnoticed by the victim. These packages are usually registered in
repositories such as NPM and PyPI. As prevention of this attack method,
some developers register names that resemble the legitimate site,
precluding the typosquatter's opportunities.
- Masquerading - This attack method completely duplicates the code and
the metadata of a known package, and a snippet of malicious code is added,
thereby creating a Trojan package. Unlike the typosquatting method, this
method uses the exact name of a legitimate package to deceive developers
through similarity.
- Dependency confusion - Dependency is a piece of software required for
a particular program to function. Software dependencies can be either
internal or external. In this technique, the threat actor employs a
valid name of an internal package for the malicious package and publishes
the malicious package on a public repository with a higher version number.
Since default package managers tend to prioritize higher version numbers,
this practice increases the vulnerability to malicious package attacks.
- Dependency hijacking - In this method, the threat actor compromises
a legitimate package and pushes malicious code into it. This is done by
taking over maintainers' or developers' accounts or injecting obfuscated
malicious code into a legitimate open-source project.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Windows, macOS, Linux, Development::CI/CD, Development |
| ATT&CK | [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain<br>[`T1195.001`](https://attack.mitre.org/techniques/T1195/001) Supply Chain Compromise: Compromise Software Dependencies and Development Tools<br>[`T1204`](https://attack.mitre.org/techniques/T1204) User Execution<br>[`T1218`](https://attack.mitre.org/techniques/T1218) System Binary Proxy Execution<br>[`T1499`](https://attack.mitre.org/techniques/T1499) Endpoint Denial of Service<br>[`T1559.002`](https://attack.mitre.org/techniques/T1559/002) Inter-Process Communication: Dynamic Data Exchange<br>[`T1036`](https://attack.mitre.org/techniques/T1036) Masquerading |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor uses an already existing vulnerable open-source library
component to inject malicious code.

They can use also a build-in or some type of an inherited vulnerability
in the vendor's process which allows malicious code injection.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Impairement<br>Business disruption<br>Lose Capabilities<br>Competitive disadvantage | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Business disruption<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Loss of competitive advantage |
| Leverage | Infrastructure Compromise<br>Tampering | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| macOS | Apple macOS operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Development | Software development tools and platforms |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate software dependencies and development tools prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate application software prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1204`](https://attack.mitre.org/techniques/T1204) | User Execution | Execution | *No rule* | An adversary may rely upon specific actions by a user in order to gain execution. |
| [`T1559.002`](https://attack.mitre.org/techniques/T1559/002) | Inter-Process Communication: Dynamic Data Exchange | Execution | *No rule* | Adversaries may use Windows Dynamic Data Exchange (DDE) to execute arbitrary commands. |
| [`T1036`](https://attack.mitre.org/techniques/T1036) | Masquerading | Stealth | *No rule* | Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. |
| [`T1218`](https://attack.mitre.org/techniques/T1218) | System Binary Proxy Execution | Stealth | *No rule* | Adversaries may bypass process and/or signature-based defenses by proxying execution of malicious content with signed, or otherwise trusted, binaries. |
| [`T1499`](https://attack.mitre.org/techniques/T1499) | Endpoint Denial of Service | Impact | *No rule* | Adversaries may perform Endpoint Denial of Service (DoS) attacks to degrade or block the availability of services to users. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Legitimate software dependency injected with malicious code
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr2{{"Adversary publishing<br>malicious NPM packages to<br>compromise software"}}
    end
    thr1{{"Legitimate software<br>dependency injected with<br>malicious code"}}
    thr1 ==>|"implemented"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://learn.snyk.io/lesson/compromise-of-legitimate-package/?ecosystem=python](https://learn.snyk.io/lesson/compromise-of-legitimate-package/?ecosystem=python) |
| Public | 2 | [https://madhureshgupta.home.blog/2020/03/27/what-are-libraries-frameworks-and-packages/](https://madhureshgupta.home.blog/2020/03/27/what-are-libraries-frameworks-and-packages/) |
| Public | 3 | [https://www.tripwire.com/state-of-security/understanding-malicious-package-attacks-and-defense-strategies-robust](https://www.tripwire.com/state-of-security/understanding-malicious-package-attacks-and-defense-strategies-robust) |
| Public | 4 | [https://www.microsoft.com/en-us/security/blog/2025/04/15/threat-actors-misuse-node-js-to-deliver-malware-and-other-malicious-payloads](https://www.microsoft.com/en-us/security/blog/2025/04/15/threat-actors-misuse-node-js-to-deliver-malware-and-other-malicious-payloads) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b6887f4b-eeae-462c-a2ac-7454efb5eabc` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-04-23` |
| Modified | `2025-04-23` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
