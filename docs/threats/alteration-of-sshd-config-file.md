[Catalogue](../README.md) / [Threat vectors](README.md)

# Alteration of sshd_config file

*Threat vector · `threat::1.0` · version 1 · modified 2025-01-07 · TLP:CLEAR*

This threat vector highlights the risk associated with unauthorized access or 
alteration of the `sshd_config` file on Linux systems. Adversaries who manage 
to gain elevated privileges (root or sudo) can modify SSH service parameters 
in `sshd_config` to allow additional keys, redirect ports, or weaken 
authentication requirements.  

Possible scenario done by a threat actor :

### Adding Rogue SSH Keys
An attacker with root or sudo privileges could append a malicious public key to 
the authorized_keys directive in sshd_config. For instance:

```bash
echo "AuthorizedKeysFile /etc/ssh/my_malicious_keys" >> /etc/ssh/sshd_config
```
They might then place their public key in that file. This allows them to log in 
via SSH without needing a password, often bypassing standard detection.  

### Enabling Root Login
If an organization has wisely disabled direct root login, an attacker could revert 
that setting in sshd_config:

```bash
sed -i 's/^#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
```
By doing so, they allow themselves to authenticate as root directly.  

### Allowing Password Authentication
In secure environments, SSH often requires key-based authentication. 
An attacker might weaken this by enabling password-based access and choosing 
easy-to-guess credentials:

```bash
sed -i 's/^PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
```
Once changed, brute-force or credential-stuffing techniques become more feasible, 
helping the adversary maintain illicit access.  

### Redirecting SSH Ports
Defenders commonly monitor TCP port 22 for suspicious activities. An attacker 
could modify sshd_config to run SSH on a high or less-monitored port:

```bash
sed -i 's/^Port 22/Port 2222/' /etc/ssh/sshd_config
```
This tactic helps attackers blend into legitimate traffic patterns or bypass 
perimeter defenses that only monitor the default SSH port.  

### Creating Hidden Backdoors
Attackers may add an additional Match block in sshd_config that grants special 
privileges to a specific user or from a specific IP range:

```bash
echo "Match User hiddenuser
    X11Forwarding yes
    AllowTcpForwarding yes" >> /etc/ssh/sshd_config
```
This configuration could stealthily enable features like port forwarding, 
further helping attackers evade detection and maintain persistence.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Persistence |
| Surface | Linux, Azure::Compute::Virtual Machines, Windows::Desktop |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] Wizard Spider, UNC1878, [Enterprise] TeamTNT, TeamTNT |
| ATT&CK | [`T1098.004`](https://attack.mitre.org/techniques/T1098/004) Account Manipulation: SSH Authorized Keys |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Threat actor must have root or sudo privileges on the target Linux system, 
as well as the ability to interact with sshd_config 
(e.g., via nano, vim, vi, or cat commands), before this threat is realized.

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
| Impact | Data Breach<br>Business disruption<br>Reputational Damages | Non-public information has been accessed from the outside, and successfully extracted.<br>Business disruption<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered. |
| Leverage | Tampering<br>Modify configuration<br>Elevation of privilege | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet.<br>Modify configuration or services<br>Capacity to augment leverage over the target system by upgrading the compromised access rights |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Persistence | Any access, action or change to a system that gives an attacker persistent presence on the system. |

## Surface

| Surface | Description |
| --- | --- |
| Linux | Linux-based operating systems (all distributions) |
| Azure::Compute::Virtual Machines | Azure Virtual Machines |
| Windows::Desktop | Microsoft Windows desktop editions |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] TeamTNT](https://attack.mitre.org/groups/G0139) | `att&ck::G0139` | att&ck | [TeamTNT](https://attack.mitre.org/groups/G0139) is a threat group that has primarily targeted cloud and containerized environments. |
| TeamTNT | `misp::27de6a09-844b-4dcb-9ff9-7292aad826ba` | misp | In early Febuary, 2021 TeamTNT launched a new campaign against Docker and Kubernetes environments. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1098.004`](https://attack.mitre.org/techniques/T1098/004) | Account Manipulation: SSH Authorized Keys | Persistence, Privilege Escalation | *No rule* | Adversaries may modify the SSH <code>authorized_keys</code> file to maintain persistence on a victim host. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://research.splunk.com/endpoint/acb3ea33-70f7-47aa-b335-643b3aebcb2f/](https://research.splunk.com/endpoint/acb3ea33-70f7-47aa-b335-643b3aebcb2f/) |
| Public | 2 | [https://www.hackingarticles.in/ssh-penetration-testing-port-22/](https://www.hackingarticles.in/ssh-penetration-testing-port-22/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `b32ced71-138b-4076-8376-4f13161af4b0` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2025-01-07` |
| Modified | `2025-01-07` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
