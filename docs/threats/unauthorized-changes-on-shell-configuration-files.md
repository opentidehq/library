[Catalogue](../README.md) / [Threat vectors](README.md)

# Unauthorized changes on shell configuration files

*Threat vector · `threat::1.0` · version 1 · modified 2025-01-17 · TLP:CLEAR*

Attacker may change critical files on Unix-like systems,

* shell initialisation and configuration, such as:
  - `/etc/profile`, `/etc/shells`, `/etc/profile.d/*`, `/etc/bash.bashrc`, 
  `/etc/bashrc`, `/etc/zsh/zprofile`, `/etc/zsh/zshrc`, `/etc/zsh/zlogin`, 
  `/etc/zsh/zlogout`, `/etc/csh.cshrc`, `/etc/csh.login`,
* as well as root-owned configuration files, such as:
  * `/root/.bashrc`, `/root/.bash_profile`, `/root/.profile`, `/root/.zshrc`, 
  `/root/.zprofile`
* and user-specific files, such as:
  * `/home/*/.bashrc`, `/home/*/.zshrc`, `/home/*/.bash_profile`, 
  `/home/*/.zprofile`, `/home/*/.profile`, `/home/*/.bash_login`, 
  `/home/*/.bash_logout`, `/home/*/.zlogin`, `/home/*/.zlogout`

These files are typically executed whenever a user logs in or spawns a new 
shell session. By manipulating these files, attackers may:

1. **Introduce malicious code** by modifying the configuration files with 
the objective of dropping malware to the compromised system, such as 
Backdoors or Trojans.
2. **Alter system settings**: Changes to the configuration files can modify 
system settings, such as environment variables, PATH variables, or other 
critical settings, which can compromise the system's security and integrity.
3. **Disable security features** such as audit logging or access controls, 
to evade detection or gain unauthorized access to the system.
4. **Create unauthorized access**: Modifications to the configuration files 
can create unauthorized access points, such as adding new users or modifying 
existing user accounts.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Linux, macOS, Windows::Desktop, Web Servers |
| Actors | [Enterprise] TeamTNT, TeamTNT, [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] APT28, APT28 |
| ATT&CK | [`T1546.004`](https://attack.mitre.org/techniques/T1546/004) Event Triggered Execution: Unix Shell Configuration Modification |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversary must have the ability to modify or replace shell configuration files 
(e.g., .bashrc, .profile) through existing privileges or successful elevation 
of privileges on the target host.

**Kill chain** (phase 6 of 18, stage Initial Foothold): … Social Engineering → Exploitation → **Persistence** → Defense Evasion → Command & Control …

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
        kc6(["Persistence<br>this threat"])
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
    class kc6 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc6 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Data Breach<br>Reputational Damages<br>Business disruption | Non-public information has been accessed from the outside, and successfully extracted.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Business disruption |
| Leverage | Elevation of privilege<br>Modify configuration<br>Log tampering<br>New Accounts<br>Modify privileges<br>Modify data | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify configuration or services<br>Log tampering or modification<br>Ability to create new arbitrary user accounts.<br>Modify privileges or permissions<br>Modify stored data or content |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| macOS | Apple macOS operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] TeamTNT](https://attack.mitre.org/groups/G0139) | `att&ck::G0139` | att&ck | [TeamTNT](https://attack.mitre.org/groups/G0139) is a threat group that has primarily targeted cloud and containerized environments. |
| TeamTNT | `misp::27de6a09-844b-4dcb-9ff9-7292aad826ba` | misp | In early Febuary, 2021 TeamTNT launched a new campaign against Docker and Kubernetes environments. |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1546.004`](https://attack.mitre.org/techniques/T1546/004) | Event Triggered Execution: Unix Shell Configuration Modification | Persistence, Privilege Escalation | *No rule* | Adversaries may establish persistence through executing malicious commands triggered by a user’s shell. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/66f737c6-3f7f-46ed-8e9b-cc0e5bf01f04/](https://research.splunk.com/endpoint/66f737c6-3f7f-46ed-8e9b-cc0e5bf01f04/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `97589310-35d6-4e7d-a8b5-2d6cfc6375f4` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-01-17` |
| Modified | `2025-01-17` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
