[Catalogue](../README.md) / [Threat vectors](README.md)

# access to management plane of security, network, or endpoint management appliances

*Threat vector · `threat::1.0` · version 3 · modified 2023-08-10 · TLP:CLEAR*

### overall description
Cyber espionage threat actors continue to target technologies that do not 
support endpoint detection and response (EDR) solutions such as firewalls, 
IoT devices, hypervisors, VPN technologies (e.g. Fortinet, SonicWall, 
Pulse Secure, and others) or endpoint management solutions like 
Endpoint Manager Mobile (EPMM).  

Those targets are often delivered as appliances (bundle of hardware and 
software) and most of the time they do not have full-fleshed OS features 
and come with limited command line interfaces.  

Best practice is to have out-of-band (OoB) management from a central 
management console (dedicated network segment).  

Network seggregation, identity and access management for this OoB segment 
has to be strictly configured and monitoring in place to detect any unusual
source, account or actions performed.  

This can be a challenging objective as it depends on the level of verbosity
of aufit logs (if any).  

If configuration is loose or management access is inadvertly allowed 
from other interfaces, attackers may use valid accounts to access the 
management plane of the device.  

Moreover those devices are most of the time by definition inline of 
network flows coming from Internet. Attacker may obtain a Zero-day 
vulnerability resulting in access to command line interface of the 
device from the Internet-facing interfaces or privileged access 
(adminitrator).

### examples of specific attacks
#### attack against Fortinet Fortigate firewall
The attack against Fortigate is an illustration of the latter.  
The following appliances have been in scope:
  - FortiGate: FortiGate units are network firewall devices which allow 
  for the control and monitoring of network traffic passing through the
  devices.
  - FortiManager: The FortiManager acts as a centralized management
  platform for managing Fortinet devices.
  - FortiAnalyzer: The FortiAnalyzer acts as a centralized log management 
  solution for Fortinet devices as well as a reporting platform.

The following steps generally describe the actions the threat actor took:
  - Utilized a directory traversal zero-day (CVE-2022-41328) exploit to 
  write files to FortiGate firewall disks outside of the normal bounds 
  allowed with shell access.
  - Maintained persistent access with Super Administrator privileges within
   FortiGate Firewalls through ICMP port knocking 
  - Circumvented firewall rules active on FortiManager devices with a 
  passive traffic redirection utility, enabling continued connections to 
  persistent backdoors with Super Administrator privileges
  - Established persistence on FortiManager and FortiAnalyzer devices 
  through a custom API endpoint created within the device
  - Disabled OpenSSL 1.1.0 digital signature verification of system files
   through targeted corruption of boot files 

#### attack against Ivanti Endpoint Manager Mobile (EPMM) 
"An authentication bypass vulnerability in Ivanti EPMM allows unauthorized 
users to access restricted functionality or resources of the application 
without proper authentication,"  

A "trusted source" informed Ivanti that CVE-2023-35078 was exploited in 
attacks against a limited number of customers.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Embedded, Linux, Windows, Routers, Virtualisation::VMware ESXi, Firewalls, Network Security::IDS, Switches, Web Servers |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Gamaredon Group, Gamaredon Group, [Enterprise] Mustang Panda, RedDelta, [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] Threat Group-3390, APT27, [Enterprise] GALLIUM, GALLIUM, [Enterprise] MuddyWater, MuddyWater, [Enterprise] MuddyWater, MuddyWater |
| ATT&CK | [`T1027`](https://attack.mitre.org/techniques/T1027) Obfuscated Files or Information<br>[`T1068`](https://attack.mitre.org/techniques/T1068) Exploitation for Privilege Escalation<br>[`T1070`](https://attack.mitre.org/techniques/T1070) Indicator Removal<br>[`T1070.003`](https://attack.mitre.org/techniques/T1070/003) Indicator Removal: Clear Command History<br>[`T1070.004`](https://attack.mitre.org/techniques/T1070/004) Indicator Removal: File Deletion<br>[`T1078`](https://attack.mitre.org/techniques/T1078) Valid Accounts<br>[`T1140`](https://attack.mitre.org/techniques/T1140) Deobfuscate/Decode Files or Information<br>[`T1202`](https://attack.mitre.org/techniques/T1202) Indirect Command Execution<br>[`T1222`](https://attack.mitre.org/techniques/T1222) File and Directory Permissions Modification<br>[`T1497`](https://attack.mitre.org/techniques/T1497) Virtualization/Sandbox Evasion<br>[`T1497.001`](https://attack.mitre.org/techniques/T1497/001) Virtualization/Sandbox Evasion: System Checks |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** The attackers need a way to reach to the appliance from Internet. 
Either 
- Direct network connectivity for example appliances manageable 
behind a reverse proxy e.g. Ivanti Endpoint Manager Mobile.
- Indirect network connectivity to the devices. 
This is the case for network appliances like firewall, VPN, etc. 
Those appliances are inline to process network traffic 
therefore packets or requests might be crafted to access the 
apliance itself.
And then attackers need a way to get access on the managment plane 
of the appliance. Quite often, this is enabled by
- a Zero-day or unpatched vulnerability.
- or compromised valid credentials and poor controls on the 
management plane of the devices (no restriction on administrative 
actions from Internet-facing interface)

**Kill chain** (phase 7 of 18, stage Initial Foothold): … Exploitation → Persistence → **Defense Evasion** → Command & Control → Pivoting …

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
        kc7(["Defense Evasion<br>this threat"])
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
    class kc7 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc7 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Business disruption<br>Data Breach<br>Lose Capabilities<br>Operating costs | Business disruption<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>Increased operating costs |
| Leverage | Elevation of privilege<br>Information Disclosure<br>Infrastructure Compromise<br>Log tampering<br>Modify configuration<br>Modify privileges<br>New Accounts<br>Software installation<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Log tampering or modification<br>Modify configuration or services<br>Modify privileges or permissions<br>Ability to create new arbitrary user accounts.<br>Software installation or code modification<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Embedded | Embedded and real-time operating systems |
| Linux | Linux-based operating systems (all distributions) |
| Windows | Microsoft Windows operating systems (all versions) |
| Routers | Network routers |
| Virtualisation::VMware ESXi | Broadcom VMware ESXi bare-metal Type 1 hypervisor |
| Firewalls | Network firewall appliances and software |
| Network Security::IDS | Intrusion detection and prevention systems |
| Switches | Network switches |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Gamaredon Group](https://attack.mitre.org/groups/G0047)<br>*also IRON TILDEN, Primitive Bear, ACTINIUM, Armageddon and 4 more* | `att&ck::G0047` | att&ck | [Gamaredon Group](https://attack.mitre.org/groups/G0047) is a suspected Russian cyber espionage group that has targeted military, law enforcement, judiciary, non-profit, and non-governmental organizations in Ukraine since at least 2013. |
| Gamaredon Group | `misp::1a77e156-76bc-43f5-bdd7-bd67f30fbbbb` | misp | Unit 42 threat researchers have recently observed a threat group distributing new, custom developed malware. |
| [[Enterprise] Mustang Panda](https://attack.mitre.org/groups/G0129)<br>*also TA416, RedDelta, BRONZE PRESIDENT, STATELY TAURUS and 11 more* | `att&ck::G0129` | att&ck | [Mustang Panda](https://attack.mitre.org/groups/G0129) is a China-based cyber espionage threat actor that has been conducting operations since at least 2012. |
| RedDelta | `misp::fceed509-938e-4f9e-acd4-76e6c28dc6f1` | misp | Likely Chinese state-sponsored threat activity group RedDelta targeting organizations within Europe and Southeast Asia using a customized variant of the PlugX backdoor. |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] Threat Group-3390](https://attack.mitre.org/groups/G0027)<br>*also Earth Smilodon, TG-3390, Emissary Panda, BRONZE UNION and 4 more* | `att&ck::G0027` | att&ck | [Threat Group-3390](https://attack.mitre.org/groups/G0027) is a Chinese threat group that has extensively used strategic Web compromises to target victims. |
| APT27 | `misp::834e0acd-d92a-4e38-bb14-dc4159d7cb32` | misp | A China-based actor that targets foreign embassies to collect data on government, defence, and technology sectors. |
| [[Enterprise] GALLIUM](https://attack.mitre.org/groups/G0093)<br>*also Granite Typhoon* | `att&ck::G0093` | att&ck | [GALLIUM](https://attack.mitre.org/groups/G0093) is a cyberespionage group that has been active since at least 2012, primarily targeting telecommunications companies, financial institutions, and government entities in Afghanistan… |
| GALLIUM | `misp::e400b6c5-77cf-453d-ba0f-44575583ac6c` | misp | GALLIUM, is a threat actor believed to be targeting telecommunication providers over the world, mostly South-East Asia, Europe and Africa. |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1078`](https://attack.mitre.org/techniques/T1078) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Stealth | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. |
| [`T1068`](https://attack.mitre.org/techniques/T1068) | Exploitation for Privilege Escalation | Privilege Escalation | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. |
| [`T1027`](https://attack.mitre.org/techniques/T1027) | Obfuscated Files or Information | Stealth | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md)<br>[Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may attempt to make an executable or file difficult to discover or analyze by encrypting, encoding, or otherwise obfuscating its contents on the system or in transit. |
| [`T1070`](https://attack.mitre.org/techniques/T1070) | Indicator Removal | Stealth | *No rule* | Adversaries may selectively delete or modify artifacts generated to reduce indications of their presence and blend in with legitimate activity. |
| [`T1070.003`](https://attack.mitre.org/techniques/T1070/003) | Indicator Removal: Clear Command History | Stealth | *No rule* | In addition to clearing system logs, an adversary may clear the command history of a compromised account to conceal the actions undertaken during an intrusion. |
| [`T1070.004`](https://attack.mitre.org/techniques/T1070/004) | Indicator Removal: File Deletion | Stealth | *No rule* | Adversaries may delete files left behind by the actions of their intrusion activity. |
| [`T1140`](https://attack.mitre.org/techniques/T1140) | Deobfuscate/Decode Files or Information | Stealth | [RBA_RR - WIN base64 encoded powershell payload](../rules/rba-rr-win-base64-encoded-powershell-payload.md) | Adversaries may use [Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027) to hide artifacts of an intrusion from analysis. |
| [`T1202`](https://attack.mitre.org/techniques/T1202) | Indirect Command Execution | Stealth | *No rule* | Adversaries may abuse utilities that allow for command execution to bypass security restrictions that limit the use of command-line interpreters. |
| [`T1497`](https://attack.mitre.org/techniques/T1497) | Virtualization/Sandbox Evasion | Stealth, Discovery | *No rule* | Adversaries may employ various means to detect and avoid virtualization and analysis environments. |
| [`T1497.001`](https://attack.mitre.org/techniques/T1497/001) | Virtualization/Sandbox Evasion: System Checks | Stealth, Discovery | *No rule* | Adversaries may employ various system checks to detect and avoid virtualization and analysis environments. |
| [`T1222`](https://attack.mitre.org/techniques/T1222) | File and Directory Permissions Modification | Defense Impairment | *No rule* | Adversaries may modify file or directory permissions/attributes to evade access control lists (ACLs) and access protected files. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.mandiant.com/resources/blog/fortinet-malware-ecosystem](https://www.mandiant.com/resources/blog/fortinet-malware-ecosystem) |
| Public | 2 | [https://forums.ivanti.com/s/article/CVE-2023-35078-Remote-unauthenticated-API-access-vulnerability?language=en_US](https://forums.ivanti.com/s/article/CVE-2023-35078-Remote-unauthenticated-API-access-vulnerability?language=en_US) |
| Public | 3 | [https://www.bleepingcomputer.com/news/security/ivanti-patches-mobileiron-zero-day-bug-exploited-in-attacks/](https://www.bleepingcomputer.com/news/security/ivanti-patches-mobileiron-zero-day-bug-exploited-in-attacks/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `63ab0120-28bc-4081-8184-c45d68b144b2` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2023-05-19` |
| Modified | `2023-08-10` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
