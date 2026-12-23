[Catalogue](../README.md) / [Threat vectors](README.md)

# Supply chain compromise via software update mechanism

*Threat vector · `threat::1.0` · version 1 · modified 2025-10-15 · TLP:CLEAR*

The SolarWinds supply chain attack, also known as SUNBURST or Solorigate, represents one of the 
most sophisticated cyber espionage campaigns in history. Between March and June 2020, threat actors 
compromised the software build and distribution system of SolarWinds, a major IT management software 
provider. The attackers injected malicious code into legitimate software updates of the SolarWinds 
Orion Platform, affecting approximately 18,000 customers worldwide.

## Attack Methodology

The attack unfolded in multiple sophisticated stages:

### Initial Compromise
Threat actors gained access to SolarWinds' software development environment, potentially through
compromised credentials or exploitation of vulnerabilities. This initial access provided the attackers
with the ability to modify the Orion Platform source code during the build process.

### Malicious Code Injection
The attackers injected a backdoor (dubbed SUNBURST/Solorigate) into the SolarWinds.Orion.Core.BusinessLayer.dll
dynamic link library. The malicious code was designed to:
- Remain dormant for approximately 12-14 days after installation
- Masquerade as legitimate Orion Improvement Program (OIP) functionality
- Use domain generation algorithms (DGA) to resolve command and control infrastructure
- Employ multiple evasion techniques to avoid detection

### Distribution via Legitimate Updates
The trojanized updates were digitally signed with SolarWinds' legitimate code-signing certificate,
lending credibility to the malicious packages. Organizations that automatically applied updates or
manually installed updates between versions 2019.4 through 2020.2.1 HF1 unknowingly deployed the backdoor.

### Command and Control
SUNBURST used sophisticated C2 mechanisms:
- DNS requests to avsvmcloud[.]com to resolve actual C2 servers
- HTTP/HTTPS communications disguised as Orion Improvement Program traffic
- Multiple C2 domains using cloud and content delivery networks
- Victim-specific C2 infrastructure allocation

### Post-Exploitation Activities
After establishing persistent access, attackers:
- Conducted extensive reconnaissance of victim networks
- Moved laterally to cloud environments (Azure, Microsoft 365)
- Stole authentication credentials and certificates
- Accessed sensitive email communications
- Deployed additional backdoors and tools (TEARDROP, RAINDROP, etc.)
- Maintained long-term persistent access

## Impact and Scope

The campaign affected numerous high-value targets including:
- U.S. government agencies (Treasury, State, Commerce, Homeland Security, Energy, NIH)
- Critical infrastructure organizations
- Technology companies (Microsoft, Cisco, Intel, VMware, Palo Alto Networks)
- Telecommunications providers
- Think tanks and consulting firms
- Over 100 private sector companies

## Detection Challenges

The attack was particularly difficult to detect due to:
- Use of legitimate, signed software updates
- Sophisticated operational security practices
- Low-and-slow approach to avoid anomaly detection
- Use of victim infrastructure for C2 communications
- Minimal forensic artifacts
- Encrypted communications
- Integration with legitimate network management tools

## Defense Recommendations

Organizations should implement multiple layers of defense:
- Enhanced supply chain security assessment
- Software composition analysis
- Code signing verification and monitoring
- Network traffic analysis for anomalous patterns
- Enhanced endpoint detection and response (EDR)
- Privileged access management
- Zero-trust architecture implementation
- Regular security audits of third-party software
- Incident response planning for supply chain compromises

This threat vector demonstrates the catastrophic potential of supply chain compromises and the
need for comprehensive security measures that extend beyond traditional perimeter defenses to
encompass the entire software development and distribution lifecycle.

| Property | Value |
| --- | --- |
| Criticality | Emergency |
| Severity | National cyber emergency |
| Surface | Windows, Azure, Azure::Security::Entra ID, Microsoft::Microsoft 365, AWS, Microsoft, Development::CI/CD, Development, Web Servers, Entra ID, Application Layer::HTTP |
| Actors | [Enterprise] APT29 |
| ATT&CK | [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) Supply Chain Compromise: Compromise Software Supply Chain<br>[`T1195`](https://attack.mitre.org/techniques/T1195) Supply Chain Compromise<br>[`T1199`](https://attack.mitre.org/techniques/T1199) Trusted Relationship<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1218.011`](https://attack.mitre.org/techniques/T1218/011) System Binary Proxy Execution: Rundll32<br>[`T1027`](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information<br>[`T1140`](https://attack.mitre.org/techniques/T1140) Deobfuscate/Decode Files or Information<br>[`T1071`](https://attack.mitre.org/techniques/T1071) Application Layer Protocol<br>[`T1071.001`](https://attack.mitre.org/techniques/T1071/001) Application Layer Protocol: Web Protocols<br>[`T1095`](https://attack.mitre.org/techniques/T1095) Non-Application Layer Protocol<br>[`T1571`](https://attack.mitre.org/techniques/T1571) Non-Standard Port<br>[`T1573`](https://attack.mitre.org/techniques/T1573) Encrypted Channel<br>[`T1070`](https://attack.mitre.org/techniques/T1070) Indicator Removal<br>[`T1070.004`](https://attack.mitre.org/techniques/T1070/004) Indicator Removal: File Deletion<br>[`T1070.006`](https://attack.mitre.org/techniques/T1070/006) Indicator Removal: Timestomp<br>[`T1562.001`](https://attack.mitre.org/techniques/T1562/001) Impair Defenses: Disable or Modify Tools<br>[`T1562`](https://attack.mitre.org/techniques/T1562) Impair Defenses<br>[`T1036.005`](https://attack.mitre.org/techniques/T1036/005) Masquerading: Match Legitimate Resource Name or Location<br>[`T1036`](https://attack.mitre.org/techniques/T1036) Masquerading |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Emergency**. An Emergency priority incident poses an imminent threat to the provision of wide-scale critical infrastructure services, national government stability, or human lives.

**Terrain:** Organizations using the compromised software (SolarWinds Orion Platform versions 2019.4 through 2020.2.1 HF1)
that installed trojanized updates between March and June 2020. The attack vector requires:
- Legitimate software update mechanism in place
- Trust relationship between software vendor and customer
- Network connectivity to software vendor update servers
- Administrative privileges for software installation/update
- Insufficient supply chain security controls
- Limited visibility into software build and update processes

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | National cyber emergency | A cyber attack which causes sustained disruption of (inter)national essential services or affects (inter)national national security, leading to severe economic or social consequences or to loss of life. |
| Impact | National Security<br>Catastrophic Loss<br>Data Breach<br>IP Loss<br>Reputational Damages<br>Business disruption | The vector execution will expose or destroy such sufficient critical information infrastructure that the country will have to intervene due to loss to key national or international functions.<br>The organization will lose a major part of its capacity to fulfill its strategic objective, and may not be able to recover fully or at all.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Business disruption |
| Leverage | Infrastructure Compromise<br>Information Disclosure<br>Dwelling<br>Elevation of privilege<br>Spoofing<br>Tampering | The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Very Likely | Highly probable - 80-95% |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Azure | Microsoft Azure cloud platform |
| Azure::Security::Entra ID | Microsoft Entra ID in Azure (cloud identity) |
| Microsoft::Microsoft 365 | Microsoft 365 cloud-based productivity suite (formerly Office 365) |
| AWS | Amazon Web Services cloud platform |
| Microsoft | Microsoft application ecosystem |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Development | Software development tools and platforms |
| Web Servers | HTTP servers and reverse proxies |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1195`](https://attack.mitre.org/techniques/T1195) | Supply Chain Compromise | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate products or product delivery mechanisms prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1195.002`](https://attack.mitre.org/techniques/T1195/002) | Supply Chain Compromise: Compromise Software Supply Chain | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate application software prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1199`](https://attack.mitre.org/techniques/T1199) | Trusted Relationship | Initial Access | *No rule* | Adversaries may breach or otherwise leverage organizations who have access to intended victims. |
| [`T1027`](https://attack.mitre.org/techniques/T1027) | Obfuscated Files or Information | Stealth | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may attempt to make an executable or file difficult to discover or analyze by encrypting, encoding, or otherwise obfuscating its contents on the system or in transit. |
| [`T1036`](https://attack.mitre.org/techniques/T1036) | Masquerading | Stealth | *No rule* | Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. |
| [`T1036.005`](https://attack.mitre.org/techniques/T1036/005) | Masquerading: Match Legitimate Resource Name or Location | Stealth | *No rule* | Adversaries may match or approximate the name or location of legitimate files, Registry keys, or other resources when naming/placing them. |
| [`T1070`](https://attack.mitre.org/techniques/T1070) | Indicator Removal | Stealth | *No rule* | Adversaries may selectively delete or modify artifacts generated to reduce indications of their presence and blend in with legitimate activity. |
| [`T1070.004`](https://attack.mitre.org/techniques/T1070/004) | Indicator Removal: File Deletion | Stealth | *No rule* | Adversaries may delete files left behind by the actions of their intrusion activity. |
| [`T1070.006`](https://attack.mitre.org/techniques/T1070/006) | Indicator Removal: Timestomp | Stealth | *No rule* | Adversaries may modify file time attributes to hide new files or changes to existing files. |
| [`T1140`](https://attack.mitre.org/techniques/T1140) | Deobfuscate/Decode Files or Information | Stealth | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may use [Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027) to hide artifacts of an intrusion from analysis. |
| [`T1218.011`](https://attack.mitre.org/techniques/T1218/011) | System Binary Proxy Execution: Rundll32 | Stealth | *No rule* | Adversaries may abuse rundll32.exe to proxy execution of malicious code. |
| [`T1071`](https://attack.mitre.org/techniques/T1071) | Application Layer Protocol | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using OSI application layer protocols to avoid detection/network filtering by blending in with existing traffic. |
| [`T1071.001`](https://attack.mitre.org/techniques/T1071/001) | Application Layer Protocol: Web Protocols | Command and Control | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. |
| [`T1095`](https://attack.mitre.org/techniques/T1095) | Non-Application Layer Protocol | Command and Control | *No rule* | Adversaries may use an OSI non-application layer protocol for communication between host and C2 server or among infected hosts within a network. |
| [`T1571`](https://attack.mitre.org/techniques/T1571) | Non-Standard Port | Command and Control | *No rule* | Adversaries may communicate using a protocol and port pairing that are typically not associated (for example, HTTPS over port 8088 or port 587 as opposed to the traditional port 443). |
| [`T1573`](https://attack.mitre.org/techniques/T1573) | Encrypted Channel | Command and Control | *No rule* | Adversaries may employ an encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. |
| [`T1562`](https://attack.mitre.org/techniques/T1562) | Impair Defenses | Defense Evasion | *No rule* | Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms. |
| [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) | Impair Defenses: Disable or Modify Tools | Defense Evasion | *No rule* | Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-352a) |
| Public | 2 | [https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/](https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/) |
| Public | 3 | [https://www.fireeye.com/blog/threat-research/2020/12/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor.html](https://www.fireeye.com/blog/threat-research/2020/12/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor.html) |
| Public | 4 | [https://attack.mitre.org/campaigns/C0024/](https://attack.mitre.org/campaigns/C0024/) |
| Public | 5 | [https://www.ncsc.gov.uk/news/solarwinds-advisory](https://www.ncsc.gov.uk/news/solarwinds-advisory) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `7290ceff-561d-49e2-b5a4-c4cfd29c09f7` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-10-15` |
| Modified | `2025-10-15` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
