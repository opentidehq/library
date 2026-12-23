[Catalogue](../README.md) / [Threat vectors](README.md)

# Change file owner to a privileged account

*Threat vector · `threat::1.0` · version 1 · modified 2024-12-13 · TLP:CLEAR*

Adversaries seeking to gain or maintain elevated privileges often target the 
ownership and permissions of critical files or directories. By changing a 
file’s owner to a privileged account (e.g., SYSTEM on Windows, `root` on Linux, 
or `root:wheel` on macOS), threat actors ensure that their malicious tools, 
binaries, or configuration files inherit elevated trust levels. 
This manipulation can facilitate various malicious objectives, including 
executing code with higher privileges, bypassing security controls, 
and evading detection.  

### Windows

Attackers may use built-in utilities such as `takeown.exe` or `icacls.exe` 
to change ownership and grant Full Control permissions to a high-privilege 
user or group.  

For instance:  
```powershell
takeown.exe /f C:\sensitive_data.txt
icacls.exe C:\sensitive_data.txt /setowner Administrator
icacls.exe C:\sensitive_data.txt /grant Administrator:F
```

By doing so, they can ensure that subsequent manipulations of these files, 
including the addition of backdoors, data exfiltration tools, 
or credential-stealing binaries, are executed under a privileged context.  

### Linux and macOS

Threat actors mainly rely on the `chown` command to modify file ownership. 
But other commands may achieve the same objective like chgrp or setfacl 

For example:
```bash
sudo chown root:root /usr/local/bin/malicious_script
```

Once a file is owned by `root`, it can be paired with setuid bits 
or extended attributes, enabling the file to run with elevated privileges.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Windows, Linux, macOS, Windows::Desktop, Active Directory, Application Layer::WMI, File Sharing, Web Servers, Database Management, Azure::Compute::Virtual Machines |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Wizard Spider, UNC1878 |
| ATT&CK | [`T1222`](https://attack.mitre.org/techniques/T1222) File and Directory Permissions Modification |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The adversary must have sufficient privileges (e.g., local administrator 
or root permissions) on the target host or domain controller to modify 
file ownership attributes.

**Kill chain** (phase 11 of 18, stage Network Propagation): … Pivoting → Discovery → **Privilege Escalation** → Execution → Credential Access …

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
        kc11(["Privilege Escalation<br>this threat"])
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
    class kc11 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc11 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Identity Theft<br>Reputational Damages<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Business disruption |
| Leverage | Elevation of privilege<br>Modify privileges<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify privileges or permissions<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Application Layer::WMI | Windows Management Instrumentation remote management protocol |
| File Sharing | Cloud file sharing and storage services |
| Web Servers | HTTP servers and reverse proxies |
| Database Management | Database management systems |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1222`](https://attack.mitre.org/techniques/T1222) | File and Directory Permissions Modification | Defense Impairment | *No rule* | Adversaries may modify file or directory permissions/attributes to evade access control lists (ACLs) and access protected files. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/7b87c556-0ca4-47e0-b84c-6cd62a0a3e90/](https://research.splunk.com/endpoint/7b87c556-0ca4-47e0-b84c-6cd62a0a3e90/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `682bf600-ec3e-4780-9f8f-8305ac602bef` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-12-13` |
| Modified | `2024-12-13` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
