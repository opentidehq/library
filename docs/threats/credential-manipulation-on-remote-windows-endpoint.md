[Catalogue](../README.md) / [Threat vectors](README.md)

# Credential manipulation on remote Windows endpoint

*Threat vector · `threat::1.0` · version 6 · modified 2023-02-07 · TLP:CLEAR*

Threat actors can perform credential manipulation on a remote Windows
endpoint with a variety of tools like: Mimikatz, WMIExec, WinRM-based,
PsExec, SMBExec or PowerShell or others to extract credentials from
a credential storage point on the endpoint, as example from the endpoint's
memory. This can be done by an attacker who already has gained access to
and control of one endpoint.

Requirements:

- permissions to access the remote machine
- permission/ability to run credential dumping tools
- or an ability to start a service remotely

Impacket PsExec example with username and password:

python3 psexec.py &lt;domain>/&lt;user>:&lt;pass>@&lt;target_host>

or an option with NTLM hashes

python3 psexec.py -hashes &lt;lmhash>:&lt;ntlmhash> &lt;domain>/&lt;user>@&lt;target_host>

Example for Impacket SMBExec with plaintext credentials and NTLM hashes:

python3 smbexec.py "&lt;domain>/&lt;user>:&lt;password>"@&lt;target_host>

python3 smbexec.py -hashes &lt;lmhash>:&lt;ntlmhash> &lt;domain>/&lt;user>@&lt;target_host>

Impacket suite contains a python script and can read the content of the
registry keys and decrypt the LSA Secrets passwords.

Example:

impacket-secretdump -sam /root/Desktop/sam.save -security /root/Desktop/security.save -system /root/Desktop/system.save LOCAL

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Windows, Active Directory, Windows::Desktop, Email, Remote Access, Microsoft::System Center, Web Servers |
| Actors | [Enterprise] Sandworm Team, GreyEnergy, [Enterprise] MuddyWater, MuddyWater, [Enterprise] Mustang Panda, RedDelta |
| ATT&CK | [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials<br>[`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires an already compromised Windows endpoint.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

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
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>this threat"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Nuisance | Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Tampering | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Email | Email infrastructure and services |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Sandworm Team](https://attack.mitre.org/groups/G0034)<br>*also ELECTRUM, Telebots, IRON VIKING, BlackEnergy (Group) and 6 more* | `att&ck::G0034` | att&ck | [Sandworm Team](https://attack.mitre.org/groups/G0034) is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455. |
| GreyEnergy | `misp::d52ca4c4-d214-11e8-8d29-c3e7cb78acce` | misp | ESET research reveals a successor to the infamous BlackEnergy APT group targeting critical infrastructure, quite possibly in preparation for damaging attacks |
| [[Enterprise] MuddyWater](https://attack.mitre.org/groups/G0069)<br>*also Earth Vetala, MERCURY, Static Kitten, Seedworm and 4 more* | `att&ck::G0069` | att&ck | [MuddyWater](https://attack.mitre.org/groups/G0069) is a cyber espionage group assessed to be a subordinate element within Iran's Ministry of Intelligence and Security (MOIS). |
| MuddyWater | `misp::a29af069-03c3-4534-b78b-7d1a77ea085b` | misp | The MuddyWater attacks are primarily against Middle Eastern nations. |
| [[Enterprise] Mustang Panda](https://attack.mitre.org/groups/G0129)<br>*also TA416, RedDelta, BRONZE PRESIDENT, STATELY TAURUS and 11 more* | `att&ck::G0129` | att&ck | [Mustang Panda](https://attack.mitre.org/groups/G0129) is a China-based cyber espionage threat actor that has been conducting operations since at least 2012. |
| RedDelta | `misp::fceed509-938e-4f9e-acd4-76e6c28dc6f1` | misp | Likely Chinese state-sponsored threat activity group RedDelta targeting organizations within Europe and Southeast Asia using a customized variant of the PlugX backdoor. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://pypi.org/project/pypsexec/](https://pypi.org/project/pypsexec/) |
| Public | 2 | [https://stackoverflow.com/questions/24963625/psexec-run-python-script-passed-from-host](https://stackoverflow.com/questions/24963625/psexec-run-python-script-passed-from-host) |
| Public | 3 | [https://nv2lt.github.io/windows/smb-psexec-smbexec-winexe-how-to/](https://nv2lt.github.io/windows/smb-psexec-smbexec-winexe-how-to/) |
| Public | 4 | [https://pentestlab.blog/2018/04/04/dumping-clear-text-credentials/](https://pentestlab.blog/2018/04/04/dumping-clear-text-credentials/) |
| Public | 5 | [https://blogs.blackberry.com/en/2022/10/mustang-panda-abuses-legitimate-apps-to-target-myanmar-based-victims](https://blogs.blackberry.com/en/2022/10/mustang-panda-abuses-legitimate-apps-to-target-myanmar-based-victims) |
| Public | 6 | [https://learn.microsoft.com/en-us/sysinternals/downloads/psexec](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec) |
| Public | 7 | [https://www.sentinelone.com/cybersecurity-101/mimikatz/](https://www.sentinelone.com/cybersecurity-101/mimikatz/) |
| Public | 8 | [https://www.cisa.gov/uscert/ncas/alerts/aa22-011a](https://www.cisa.gov/uscert/ncas/alerts/aa22-011a) |
| Public | 9 | [https://resources.infosecinstitute.com/topic/apt-sandworm-notpetya-technical-overview/](https://resources.infosecinstitute.com/topic/apt-sandworm-notpetya-technical-overview/) |
| Public | 10 | [https://www.avertium.com/resources/threat-reports/in-depth-iranian-apt-muddywater](https://www.avertium.com/resources/threat-reports/in-depth-iranian-apt-muddywater) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `cfc6369a-e3df-4827-bb0d-969342f1558c` |
| Schema | `threat::1.0` |
| Version | `6` |
| Created | `2023-01-27` |
| Modified | `2023-02-07` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
