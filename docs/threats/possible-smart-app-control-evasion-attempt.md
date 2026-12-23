[Catalogue](../README.md) / [Threat vectors](README.md)

# Possible Smart App Control Evasion Attempt

*Threat vector · `threat::1.0` · version 1 · modified 2025-06-24 · TLP:CLEAR*

Smart App Control is a cloud-powered security feature in Windows 11 designed to 
block malicious, untrusted, and potentially unwanted applications from running. 
It uses a combination of reputation checks and digital signatures to determine whether 
an application is safe to execute. If an app is not recognized or is considered 
risky, SAC blocks its execution.

## Main Evasion Techniques

**1. Registry Manipulation**
Registry manipulation is a common method in broader Windows attack vectors for disabling 
or bypassing security features. Adversaries may attempt to:
- **Disable or modify SAC-related registry keys** to weaken or turn off the feature.
- **Tamper with security policy settings** stored in the registry to lower protection levels.
  
**2. Code-Signing and Certificate Abuse**
One of the most prevalent methods to bypass SAC is to sign malware with a legitimate 
code-signing certificate. Attackers increasingly use Extended Validation (EV) certificates, 
which require identity verification, by impersonating legitimate businesses to obtain 
them. This allows malware to appear trustworthy and slip past SAC’s checks.

**3. Reputation-Based Evasion**
- **Reputation Hijacking:** Attackers repurpose trusted applications (like script interpreters) 
to load and execute malicious code without triggering alerts.
- **Reputation Seeding:** Attackers use seemingly innocuous binaries to trigger 
malicious behavior after a certain time or event.
- **Reputation Tampering:** Attackers alter parts of legitimate binaries to inject 
shellcode without losing their good reputation.

**4. LNK Stomping**
Attackers exploit the way Windows handles shortcut (LNK) files. By crafting LNK 
files with non-standard target paths or structures, they can remove the "mark-of-the-web" 
(MotW) tag before security checks are performed, allowing malicious payloads to 
bypass SAC.

**5. Social Engineering**
Attackers trick users into overriding security warnings or disabling SAC by posing 
as legitimate sources or using persuasive tactics.

**6. Living-Off-The-Land Binaries (LOLBins)**
Attackers abuse signed Microsoft-supplied binaries (e.g., `mshta.exe`, 
`rundll32.exe`, `regsvr32.exe`) to proxy execution of malicious scripts 
and payloads, which Smart App Control might not block if the binary is 
considered trusted.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Attack Surface Management, Windows, Windows::Desktop, Web Servers, Azure::Compute::Virtual Machines, Container Runtime::Docker, Application Layer::WMI, File Sharing |
| ATT&CK | [`T1112`](https://attack.mitre.org/techniques/T1112) Modify Registry<br>[`T1195`](https://attack.mitre.org/techniques/T1195) Supply Chain Compromise<br>[`T1204`](https://attack.mitre.org/techniques/T1204) User Execution |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adverdaries need to sign malware with a legitimate or fraudulently obtained code-signing 
certificate—especially Extended Validation (EV) certificates.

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
| Impact | Data Breach<br>IP Loss<br>Reputational Damages<br>Identity Theft<br>Monetary Loss<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>The vector will directly conduct to loss of value directly impacting the bottom line.<br>Business disruption |
| Leverage | Spoofing<br>Tampering<br>Elevation of privilege<br>Information Disclosure<br>Modify configuration<br>Modify privileges<br>Modify data | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Modify configuration or services<br>Modify privileges or permissions<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Attack Surface Management | External attack surface management and internet exposure discovery |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Container Runtime::Docker | Docker Engine container runtime |
| Application Layer::WMI | Windows Management Instrumentation remote management protocol |
| File Sharing | Cloud file sharing and storage services |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1195`](https://attack.mitre.org/techniques/T1195) | Supply Chain Compromise | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate products or product delivery mechanisms prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1204`](https://attack.mitre.org/techniques/T1204) | User Execution | Execution | *No rule* | An adversary may rely upon specific actions by a user in order to gain execution. |
| [`T1112`](https://attack.mitre.org/techniques/T1112) | Modify Registry | Persistence, Defense Impairment | *No rule* | Adversaries may interact with the Windows Registry as part of a variety of other techniques to aid in defense evasion, persistence, and execution. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://thehackernews.com/2024/08/researchers-uncover-flaws-in-windows.html](https://thehackernews.com/2024/08/researchers-uncover-flaws-in-windows.html) |
| Public | 2 | [https://thecyberexpress.com/windows-smart-app-control-smartscreen-bypass/](https://thecyberexpress.com/windows-smart-app-control-smartscreen-bypass/) |
| Public | 3 | [https://www.securitynewspaper.com/2024/08/06/five-techniques-for-bypassing-microsoft-smartscreen-and-smart-app-control-sac-to-run-malware-in-windows/](https://www.securitynewspaper.com/2024/08/06/five-techniques-for-bypassing-microsoft-smartscreen-and-smart-app-control-sac-to-run-malware-in-windows/) |
| Public | 4 | [https://www.ibm.com/think/x-force/bypassing-windows-defender-application-control-loki-c2/](https://www.ibm.com/think/x-force/bypassing-windows-defender-application-control-loki-c2/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `dcf021a5-2846-40b4-8189-2695a7a32b9a` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-06-12` |
| Modified | `2025-06-24` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
