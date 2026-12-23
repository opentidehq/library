[Catalogue](../README.md) / [Threat vectors](README.md)

# WhisperGate wiper

*Threat vector · `threat::1.0` · version 1 · modified 2024-09-11 · TLP:CLEAR*

WisperGate is a multi-stage malicious wiper disguised as ransomware,
firstly considered as ransomware but later investigations and analysis
show that it's not only disabling the work of the impacted device
but deletes/corrupts the whole hard drive and destroys the data stored
on it by wiping the master boot record. ref [1]

This is very impactful and severe type of a malware because the system
needs the MBR (the Master Boot Record) to start the operation system
during the boot.   

For the first time this type of a wiper was observed in the beginning
of the conflict between Russia and Ukraine in Feb 2022. Later the
reports published new activities of WisperGate as part of a more
broader campaign that aimed to coordinate destructive cyberattacks
against critical infrastructure and other targets in a combination
with kinetic military operations (active physical operations on
place).

The GRU's WhisperGate campaign targets government and military
institutions and the goal is to achieve as much as possible
disruption of the systems and a total lost of any stored
information on them.   

Different research investigations showed that initally it was
likely that stolen credentials provided the access point for
the deployment of the wiper. Other known for this wiper at this
moment is that it contains two types of wipers.   

1. The first wiper attempts to destroy the master boot record (MBR) and
to eradicate any recovery options. Similar to the notorious NotPetya wiper
that masqueraded as ransomware, WhisperGate is not intended to be an actual
ransom attempt, since the MBR is completely overwritten. ref [2]      

2. In the second stage, a downloader pulls the code required for
the third step. After a base64-encoded PowerShell command is executed
twice and an endpoint is requested to enter sleep mode for 20 seconds.
A Discord server URL, hardcoded into the downloader, is then pinged
to grab a .DLL file. ref [2]  

In the further stage of the attack process DLL loader is trying
to gain administrative privileges. For example, it will attempt
to escalate itself by trigger User Account Control (UAC) dialog box.
Once granted Administrator privileges it drops VBScript from a Temp
directory. The script adds the targeted logical drive to the Windows
Defenders list of exclusions, using PowerShell commands ref [5].    

The script contains encoded assembly parts. For decoding of this function,
a threat actor uses obfuscation Eazfuscator tool. It can use a combination
of RC4 and XOR loop to decode the content off the base64 string.  

The script uses another PowerShell commands further to stop the function
of Windows Defender and uses a second command with "rmdir" to recursively
delete all Windows Defender files.

The threat actors developed WhisperGate implemented their own cryptographic
functions that are built on top of standard and proven libraries. They
attempted to wipe files in a strange and seemingly slap-dash manner,
which may or may not have been intentional. ref [5]  

In Ukraine, a pro-Russian group was detected to conduct destructive attacks
such as the WhisperGate wiper attacks against ICS targets.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Surface | Industrial, Windows, AWS::Storage::EBS, Windows::Desktop, File Sharing, Customer Support, Remote Access |
| Actors | [Enterprise] Ember Bear, DEV-0586 |
| ATT&CK | [`T1485`](https://attack.mitre.org/techniques/T1485) Data Destruction<br>[`T1561.001`](https://attack.mitre.org/techniques/T1561/001) Disk Wipe: Disk Content Wipe<br>[`T1561.002`](https://attack.mitre.org/techniques/T1561/002) Disk Wipe: Disk Structure Wipe<br>[`T1562.001`](https://attack.mitre.org/techniques/T1562/001) Impair Defenses: Disable or Modify Tools<br>[`T1036`](https://attack.mitre.org/techniques/T1036) Masquerading<br>[`T1134.002`](https://attack.mitre.org/techniques/T1134/002) Access Token Manipulation: Create Process with Token |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor needs an initial entry point to the system,
for example can use stolen credentials to gain access.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Catastrophic Loss<br>National Security<br>Operating costs<br>Reputational Damages | Business disruption<br>The organization will lose a major part of its capacity to fulfill its strategic objective, and may not be able to recover fully or at all.<br>The vector execution will expose or destroy such sufficient critical information infrastructure that the country will have to intervene due to loss to key national or international functions.<br>Increased operating costs<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Denial of Service<br>Infrastructure Compromise | Threat action attempting to deny access to valid users, such as by making a web server temporarily unavailable or unusable.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |

## Surface

| Surface | Description |
| --- | --- |
| Industrial | Industrial control systems, operational technology and automation protocols |
| Windows | Microsoft Windows operating systems (all versions) |
| AWS::Storage::EBS | Amazon Elastic Block Store (block storage) |
| Windows::Desktop | Microsoft Windows desktop editions |
| File Sharing | Cloud file sharing and storage services |
| Customer Support | Customer support and helpdesk platforms |
| Remote Access | Remote access solutions (non-VPN) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Ember Bear](https://attack.mitre.org/groups/G1003)<br>*also UNC2589, Bleeding Bear, DEV-0586, Cadet Blizzard and 2 more* | `att&ck::G1003` | att&ck | [Ember Bear](https://attack.mitre.org/groups/G1003) is a Russian state-sponsored cyber espionage group that has been active since at least 2020, linked to Russia's General Staff Main Intelligence Directorate (GRU) 161st Specialist… |
| DEV-0586 | `misp::a5f64c1a-c829-4855-903d-e0ff2098b2d7` | misp | MSTIC has not found any notable associations between this observed activity, tracked as DEV-0586, and other known activity groups. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1134.002`](https://attack.mitre.org/techniques/T1134/002) | Access Token Manipulation: Create Process with Token | Privilege Escalation, Stealth | *No rule* | Adversaries may create a new process with an existing token to escalate privileges and bypass access controls. |
| [`T1036`](https://attack.mitre.org/techniques/T1036) | Masquerading | Stealth | *No rule* | Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. |
| [`T1485`](https://attack.mitre.org/techniques/T1485) | Data Destruction | Impact | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt availability to systems, services, and network resources. |
| [`T1561.001`](https://attack.mitre.org/techniques/T1561/001) | Disk Wipe: Disk Content Wipe | Impact | *No rule* | Adversaries may erase the contents of storage devices on specific systems or in large numbers in a network to interrupt availability to system and network resources. |
| [`T1561.002`](https://attack.mitre.org/techniques/T1561/002) | Disk Wipe: Disk Structure Wipe | Impact | *No rule* | Adversaries may corrupt or wipe the disk data structures on a hard drive necessary to boot a system; targeting specific critical systems or in large numbers in a network to interrupt availability to system and network resources. |
| [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) | Impair Defenses: Disable or Modify Tools | Defense Evasion | *No rule* | Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of WhisperGate wiper
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr2{{"Windows User Account<br>Control (UAC) bypass"}}
    end
    thr1{{"WhisperGate wiper"}}
    thr2 ==>|"implemented"| thr1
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
| Public | 1 | [https://arstechnica.com/security/2024/09/us-charges-russian-military-officers-for-unleashing-wiper-malware-on-ukraine/](https://arstechnica.com/security/2024/09/us-charges-russian-military-officers-for-unleashing-wiper-malware-on-ukraine/) |
| Public | 2 | [https://www.zdnet.com/article/researchers-break-down-whispergate-wiper-malware-used-in-ukraine-website-defacement/](https://www.zdnet.com/article/researchers-break-down-whispergate-wiper-malware-used-in-ukraine-website-defacement/) |
| Public | 3 | [https://www.crowdstrike.com/blog/technical-analysis-of-whispergate-malware/](https://www.crowdstrike.com/blog/technical-analysis-of-whispergate-malware/) |
| Public | 4 | [https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-057a](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-057a) |
| Public | 5 | [https://blogs.blackberry.com/en/2022/02/threat-spotlight-whispergate-wiper-wreaks-havoc-in-ukraine](https://blogs.blackberry.com/en/2022/02/threat-spotlight-whispergate-wiper-wreaks-havoc-in-ukraine) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `68ab86f6-378d-4371-ad01-6209fb95d57d` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-09-11` |
| Modified | `2024-09-11` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
