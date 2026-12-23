[Catalogue](../README.md) / [Threat vectors](README.md)

# Adversary abuses sudo elevation control mechanism

*Threat vector · `threat::1.0` · version 3 · modified 2022-12-21 · TLP:CLEAR*

Sudo is a command-line utility for Unix and Linux-based systems that can
provide an effective way to give specific user permissions to run root
(most powerful) level commands on the system. Unfortunately, some
misconfigurations in sudo functionality can allow threat actors to escalate
their privileges to root access.

If the file /etc/sudoers (used to store all sudo privileges) is modified
this can grant to the attacker elevation of privileges. Attackers may use
custom parameters with sudo to edit the sudoers file. For example -f or -l
can be used to edit this file or list which commands or binaries the
current user has access to run.

GTFOBins is a list of Unix binaries which is used by the threat actors to
bypass local security restrictions in misconfigured systems. GTFOBins
allows to search for binaries or commands whether they are executed as sudo
and if they provide access to normally restricted actions. The repo list
contains 300+ commands that could be abused for different purposes if not
configured using this filter. The current list is an open collaborative
project. Link: https://gtfobins.github.io/#+sudo

Examples: 

A "tar" option can be exploited to write to arbitrary files (works only for
GNU tar). If write data to files, it may be used for privileged writes on
the files ouside a restricted file system. A "tar" command can break out
from restricted environments, using spawn of an interactive system shell.

Reference: https://gtfobins.github.io/gtfobins/tar/

tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh

For GNU tar:
tar xf /dev/null -I '/bin/sh -c "sh <&2 1>&2"'

or (for GNU tar when limited command argument injection is available)

TF=$(mktemp)
echo '/bin/sh 0<&1' > "$TF"
tar cf "$TF.tar" "$TF"
tar xf "$TF.tar" --to-command sh
rm "$TF"*

The pkexec command can be exploited to gain a root shell and to access the
file system, escalate or maintain privilege access. 

Reference: https://gtfobins.github.io/gtfobins/pkexec/

sudo pkexec /bin/sh

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Linux, Remote Access |
| ATT&CK | [`T1548`](https://attack.mitre.org/techniques/T1548) Abuse Elevation Control Mechanism |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actor needs root level access to edit the sudoers file.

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
| Impact | Business disruption<br>Data Breach<br>Identity Theft<br>Impairement | Business disruption<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Elevation of privilege<br>Dwelling<br>Infrastructure Compromise | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| Remote Access | Remote access solutions (non-VPN) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1548`](https://attack.mitre.org/techniques/T1548) | Abuse Elevation Control Mechanism | Privilege Escalation | *No rule* | Adversaries may circumvent mechanisms designed to control privilege elevation to gain higher-level permissions. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://steflan-security.com/linux-privilege-escalation-sudo-commands-binaries/](https://steflan-security.com/linux-privilege-escalation-sudo-commands-binaries/) |
| Public | 2 | [https://gtfobins.github.io/](https://gtfobins.github.io/) |
| Public | 3 | [https://gtfobins.github.io/gtfobins/tar/](https://gtfobins.github.io/gtfobins/tar/) |
| Public | 4 | [https://gtfobins.github.io/gtfobins/pkexec/](https://gtfobins.github.io/gtfobins/pkexec/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `422098a7-567e-47fe-9e92-9fd3ec6df768` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2022-10-27` |
| Modified | `2022-12-21` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
