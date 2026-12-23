[Catalogue](../README.md) / [Threat vectors](README.md)

# Disable swapping paging devices

*Threat vector · `threat::1.0` · version 1 · modified 2025-01-03 · TLP:CLEAR*

Disable Swapping/Paging Devices is a tactic adversaries may employ to impair defenses, 
hamper forensic analyses, or disrupt normal system operations. 
By turning off, deleting, or misconfiguring the system’s paging file or swap space, 
malicious actors can limit the ability of the operating system to manage memory efficiently.  

## Evade Detection : Certain security tools or analysis processes rely on paging 
and memory snapshots. Disabling the swap or page file can complicate memory captures, 
obstructing forensic investigators from retrieving certain artifacts.  

## Cause Operational Instability : Without a functioning page file, systems may slow down 
or crash once physical RAM is fully consumed. This can be used intentionally to disrupt 
business operations or create an opening for other malicious activities 
while defenders are distracted.  

## Hide Malicious Components : Some malware frameworks attempt to evade detection 
by maintaining all malicious code in volatile memory. If system memory is not paged to disk, 
there is a slimmer trail of evidence left in permanent storage (e.g., pagefile.sys in Windows).  

### Windows 
```powershell
wmic computersystem where name="%computername%" set AutomaticManagedPagefile=False
wmic pagefileset where name="C:\\pagefile.sys" delete
```
This sequence disables the automatic page file management 
and removes the page file on the C: drive.

### Linux
```bash
swapoff -a
sed -i '/swap/d' /etc/fstab
```
This one disable all swap spaces and remove swap references from `/etc/fstab`, 
ensuring the change persists on reboot.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Windows, macOS, Linux, Windows::Desktop, Web Servers, Kerberos |
| Actors | [Enterprise] APT28, APT28, [Enterprise] APT38, Lazarus Group |
| ATT&CK | [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) Impair Defenses: Disable or Modify Tools |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** The attacker requires administrative privileges on the target operating system 
to modify or disable the system paging or swap settings. 
They may also need to leverage local management tools or scripts 
to carry out these modifications.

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
| Impact | Business disruption<br>Impairement<br>Reputational Damages | Business disruption<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Modify configuration<br>Denial of Service<br>Elevation of privilege | Modify configuration or services<br>Threat action attempting to deny access to valid users, such as by making a web server temporarily unavailable or unusable.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| macOS | Apple macOS operating systems (all versions) |
| Linux | Linux-based operating systems (all distributions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |
| Kerberos | Kerberos network authentication protocol |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) | Impair Defenses: Disable or Modify Tools | Defense Evasion | *No rule* | Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `497ccceb-c012-4830-aa61-4a046e7b6ce9` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-01-03` |
| Modified | `2025-01-03` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
