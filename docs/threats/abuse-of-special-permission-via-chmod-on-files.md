[Catalogue](../README.md) / [Threat vectors](README.md)

# Abuse of special permission via chmod on files

*Threat vector · `threat::1.0` · version 1 · modified 2025-01-16 · TLP:CLEAR*

Attackers leverage the `chmod` utility to set the SUID (Set Owner User ID), 
the SGID (Set Owner Group ID), or the Sticky bit on executables or scripts. 
By abusing these bits, an adversary can temporarily inherit root- 
or group-level privileges when the affected file is executed.  

This effectively grants them elevated rights that can be used to move laterally 
within the environment, access or exfiltrate sensitive data, or escalate 
privileges to maintain a stronger foothold on the system.  

Examples of SUID, SGID, and Sticky bit abuse:

SUID shell: Attackers can create a file with the setuid bit set and owned
by the root user, and then use that file to gain root privileges and 
execute a shell with root privileges.

SGID exploit: Attackers can find a file with the setgid bit set and owned
by a group that has elevated privileges, and then use that file to gain the
privileges of that group.

Sticky bit exploit: Attackers can set the sticky bit on a file to prevent
it from being deleted or renamed, and then use that file to store malicious
code or data.

In many Linux-based distributions (and similarly on macOS systems), 
`chmod` is widely available and not restricted in typical configurations. 
Attackers can take advantage of this by running commands such as:

```bash
chmod u+s /path/to/executable
```

or

```bash
chmod g+s /path/to/executable
```
Depending on permissions misconfigurations, these commands may succeed if the 
account in use has the necessary rights or if the system’s sudo settings 
are overly permissive.  

Once the SUID or SGID bit is set on a critical binary, any user running that 
binary subsequently executes it with elevated privileges. Threat actors have 
been observed employing this technique to gain root-level access, tamper with 
system logs, exfiltrate proprietary data, or introduce backdoors for persistence.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Privilege Escalation |
| Surface | Linux, macOS, Windows::Desktop, Web Servers |
| Actors | [Enterprise] TeamTNT, TeamTNT, [Enterprise] APT38, Lazarus Group, [Enterprise] Wizard Spider, UNC1878 |
| ATT&CK | [`T1548.001`](https://attack.mitre.org/techniques/T1548/001) Abuse Elevation Control Mechanism: Setuid and Setgid |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** An adversary must have local or SSH access to the target system, with credentials 
allowing the use of chmod or sudo. Typically, this involves default or weak 
configurations enabling chmod modifications on critical executables or scripts.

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
| Impact | Reputational Damages<br>Data Breach<br>Operating costs | Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Increased operating costs |
| Leverage | Elevation of privilege<br>Modify privileges<br>Dwelling<br>Log tampering<br>Information Disclosure | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Modify privileges or permissions<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Log tampering or modification<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Privilege Escalation | The result of techniques that provide an attacker with higher permissions on a system or network. |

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
| [[Enterprise] APT38](https://attack.mitre.org/groups/G0082)<br>*also NICKEL GLADSTONE, BeagleBoyz, Bluenoroff, Stardust Chollima and 2 more* | `att&ck::G0082` | att&ck | [APT38](https://attack.mitre.org/groups/G0082) is a North Korean state-sponsored threat group that specializes in financial cyber operations; it has been attributed to the Reconnaissance General Bureau. |
| Lazarus Group | `misp::68391641-859f-4a9a-9a1e-3e5cf71ec376` | misp | Since 2009, HIDDEN COBRA actors have leveraged their capabilities to target and compromise a range of victims; some intrusions have resulted in the exfiltration of data while others have been disruptive in nature. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1548.001`](https://attack.mitre.org/techniques/T1548/001) | Abuse Elevation Control Mechanism: Setuid and Setgid | Privilege Escalation | *No rule* | An adversary may abuse configurations where an application has the setuid or setgid bits set in order to get code running in a different (and possibly more privileged) user’s context. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/8230c407-1b47-4d95-ac2e-718bd6381386/](https://research.splunk.com/endpoint/8230c407-1b47-4d95-ac2e-718bd6381386/) |
| Public | 2 | [https://www.thehacker.recipes/infra/privilege-escalation/unix/suid-sgid-binaries](https://www.thehacker.recipes/infra/privilege-escalation/unix/suid-sgid-binaries) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `52cd3405-ddd8-40cd-be83-640a21c2b4c4` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-01-13` |
| Modified | `2025-01-16` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
