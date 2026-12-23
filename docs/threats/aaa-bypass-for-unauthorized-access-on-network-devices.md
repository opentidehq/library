[Catalogue](../README.md) / [Threat vectors](README.md)

# AAA bypass for unauthorized access on network devices

*Threat vector · `threat::1.0` · version 1 · modified 2026-06-18 · TLP:CLEAR*

LINE VIPER implements a critical capability to bypass
Authentication, Authorization, and Accounting (AAA) mechanisms on
compromised Cisco ASA devices [1]. This allows actor-controlled
devices to access the network infrastructure without proper
authentication and without generating audit logs that would normally
record access attempts.

#### AAA Mechanisms on Cisco ASA

Cisco ASA devices implement AAA as a fundamental security control
for managing access to network resources. The three components work
together to:

- **Authentication:** Verify the identity of users and devices
  attempting to access the network or device management interfaces.

- **Authorization:** Determine what authenticated users and devices
  are permitted to access, based on defined policies and access
  control lists.

- **Accounting:** Record access attempts, commands executed, and
  other activities for audit and compliance purposes.

Bypassing AAA effectively removes all three layers of this security
control, providing unfettered access to the network infrastructure.

#### Implementation and Impact

LINE VIPER's AAA bypass capability operates at the system level
within the compromised Cisco ASA device [1]. The malware modifies
authentication processing to recognise actor-controlled devices and
grant them access without proper validation.

**No Authentication Logs:** A critical aspect of this bypass is that
it prevents the generation of authentication logs for actor devices.
This provides significant operational security benefits:

- **Stealth Access:** Administrators reviewing authentication logs
  will not see any suspicious access attempts or successful logins
  from attacker infrastructure.

- **Audit Trail Evasion:** Compliance and security audits that rely
  on AAA logs will not detect unauthorised access.

- **Incident Response Blindness:** During incident response
  activities, investigators cannot rely on authentication logs to
  understand the scope of compromise or identify attacker
  infrastructure.

- **Forensic Analysis Degradation:** The lack of authentication logs
  significantly impairs forensic timeline construction and
  attribution efforts.

#### Operational Advantages

The AAA bypass provides multiple advantages for maintaining
persistent access to compromised network infrastructure [1]:

- **Persistent Administrative Access:** Actor-controlled devices can
  access management interfaces without authentication, enabling
  configuration changes, command execution, and data collection.

- **Network Pivoting:** Bypassing AAA on network security devices
  allows attackers to pivot through the network infrastructure
  without triggering authentication failures or alerts.

- **Policy Circumvention:** Authorisation policies that would
  normally restrict access to sensitive network segments or
  configurations can be completely bypassed.

- **Detection Evasion:** The absence of failed authentication
  attempts removes a common indicator of malicious activity that
  security monitoring systems typically alert on.

#### Context within LINE VIPER Capabilities

The AAA bypass capability is part of a broader set of defence
evasion and system tampering capabilities in LINE VIPER [1]:

- Works in conjunction with syslog suppression to prevent detection
  of unauthorised access and malicious activities.

- Complements the rootkit functionality that patches system
  integrity checks to hide the malware's presence.

- Enables the CLI command execution capability to operate with
  administrative privileges without authentication barriers.

The combination of AAA bypass with other LINE VIPER capabilities
creates a comprehensive compromise of the network security device,
effectively turning it into an attacker-controlled platform while
maintaining the appearance of normal operation to administrators and
security monitoring systems.

| Property | Value |
| --- | --- |
| Criticality | Severe |
| Severity | Substantial incident |
| Kill chain | Defense Evasion |
| Surface | Routers, Switches, Kerberos |
| ATT&CK | [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) Impair Defenses: Disable or Modify Tools<br>[`T1562`](https://attack.mitre.org/techniques/T1562) Impair Defenses<br>[`T1556`](https://attack.mitre.org/techniques/T1556) Modify Authentication Process<br>[`T1550`](https://attack.mitre.org/techniques/T1550) Use Alternate Authentication Material |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Severe**. A Severe priority incident is likely to result in a significant impact to public health or safety, national security, economic security, foreign relations, or civil liberties.

**Terrain:** Cisco ASA devices with LINE VIPER malware deployed that has memory-
resident hooks in the lina binary [1]. The malware operates with
sufficient privileges to modify AAA processing logic at runtime,
intercepting authentication requests before they reach legitimate
AAA validation routines. This requires prior compromise through
bootkit deployment that provides the necessary execution context and
privileges.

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
        kc6(["Persistence<br>RayInitiator GRUB bootkit<br>persistence on Cisco ASA"])
        kc7(["Defense Evasion<br>this threat"])
        kc8(["Command & Control<br>LINE VIPER shellcode<br>loader on Cisco ASA +2"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6,kc8 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Lose Capabilities<br>National Security<br>Reputational Damages<br>Data Breach | Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss.<br>The vector execution will expose or destroy such sufficient critical information infrastructure that the country will have to intervene due to loss to key national or international functions.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Elevation of privilege<br>Repudiation<br>Infrastructure Compromise<br>Tampering | Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Routers | Network routers |
| Switches | Network switches |
| Kerberos | Kerberos network authentication protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1556`](https://attack.mitre.org/techniques/T1556) | Modify Authentication Process | Persistence, Defense Impairment, Credential Access | *No rule* | Adversaries may modify authentication mechanisms and processes to access user credentials or enable otherwise unwarranted access to accounts. |
| [`T1550`](https://attack.mitre.org/techniques/T1550) | Use Alternate Authentication Material | Lateral Movement | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may use alternate authentication material, such as password hashes, Kerberos tickets, and application access tokens, in order to move laterally within an environment and bypass normal system access controls. |
| [`T1562`](https://attack.mitre.org/techniques/T1562) | Impair Defenses | Defense Evasion | *No rule* | Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms. |
| [`T1562.001`](https://attack.mitre.org/techniques/T1562/001) | Impair Defenses: Disable or Modify Tools | Defense Evasion | *No rule* | Adversaries may modify and/or disable security tools to avoid possible detection of their malware/tools and activities. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of AAA bypass for unauthorized access on network devices
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Persistence"]
        thr5{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
    end
    subgraph lane2["Defense Evasion"]
        thr1{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
    end
    subgraph lane3["Command & Control"]
        thr2{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr3{{"WebVPN authentication<br>abuse for C2 on Cisco ASA"}}
        thr4{{"ICMP tasking with TCP<br>response on network<br>devices"}}
    end
    thr1 -.->|"enabled"| thr2
    thr3 -.->|"enabled"| thr2
    thr4 -.->|"enabled"| thr2
    thr5 -->|"precedes"| thr2
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `enabled` | [LINE VIPER shellcode loader on Cisco ASA](line-viper-shellcode-loader-on-cisco-asa.md) | support | The AAA bypass capability is enabled by LINE VIPER's memory- resident hooks in the lina binary. The implant intercepts AAA processing logic at runtime before authentication requests reach legitimate AAA validation routines, granting actor-controlled devices access without generating authentication logs [1]. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of AAA bypass for unauthorized access on network devices
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"AAA bypass for<br>unauthorized access on<br>network devices"}}
        thr2{{"LINE VIPER shellcode<br>loader on Cisco ASA"}}
        thr3{{"RayInitiator GRUB bootkit<br>persistence on Cisco ASA"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect LINE VIPER Defence<br>Evasion on Cisco ASA"])
    end
    subgraph lane3["Signals"]
        sig1(("Cisco ASA Authentication<br>Log Gap for Established<br>Network Connections"))
        sig2(("Anomalous Reduction in<br>Cisco ASA Syslog Message<br>Volume"))
        sig3(("Cisco ASA System Integrity<br>Check Result Inconsistency"))
    end
    thr1 --> obj1
    thr2 --> obj1
    thr3 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1,thr2,thr3 threat
    class obj1 objective
    class sig1,sig2,sig3 signal
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Objective | [Detect LINE VIPER Defence Evasion on Cisco ASA](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md) | Downstream |
| Signal | [Anomalous Reduction in Cisco ASA Syslog Message Volume](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#anomalous-reduction-in-cisco-asa-syslog-message-volume) | Downstream |
| Signal | [Cisco ASA Authentication Log Gap for Established Network Connections](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-authentication-log-gap-for-established-network-connections) | Downstream |
| Signal | [Cisco ASA System Integrity Check Result Inconsistency](../objectives/detect-line-viper-defence-evasion-on-cisco-asa.md#cisco-asa-system-integrity-check-result-inconsistency) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/RayInitiator-LINE-VIPER/ncsc-mar-rayinitiator-line-viper.pdf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `53389577-fd8d-4ce6-9852-8365ed947c17` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2026-06-18` |
| Modified | `2026-06-18` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
