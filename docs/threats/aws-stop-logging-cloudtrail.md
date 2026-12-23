[Catalogue](../README.md) / [Threat vectors](README.md)

# AWS Stop Logging CloudTrail

*Threat vector · `threat::1.0` · version 1 · modified 2024-10-31 · TLP:CLEAR*

### AWS Stop Logging CloudTrail Threat

The "AWS Stop Logging CloudTrail" threat is a malicious action where an attacker 
deliberately disables AWS CloudTrail logging. This intentional act poses a significant 
risk to AWS users, and understanding its nature, purpose, and implications is crucial 
for maintaining and protecting CloudTrail logs.

### Nature of the Threat

1. **Definition**: It's an intentional act to stop AWS CloudTrail from recording 
API activity and events within an AWS account.
2. **Method**: The attacker uses the AWS API, specifically the `StopLogging` operation 
on a CloudTrail trail.
3. **Target**: The primary target is the CloudTrail service, which is responsible 
for logging and monitoring AWS account activity.

### Purpose and Motivation

1. **Evasion**: The main goal is to evade detection by stopping the recording of 
actions taken in the AWS environment.
2. **Concealment**: Attackers aim to hide their tracks and prevent their activities 
from being logged.
3. **Persistence**: By disabling logging, attackers can maintain access and perform 
actions without leaving a trail.

### Potential Impact

1. **Loss of Audit Trail**: Critical information about API calls and account activity 
is no longer recorded.
2. **Compliance Violations**: Many regulatory standards require continuous logging, 
which this threat violates.
3. **Increased Vulnerability**: Without logs, identifying and responding to other 
security incidents becomes significantly harder.
4. **Extended Attacker Freedom**: Attackers can perform various malicious activities 
without fear of being logged.
5. **Data Loss**: Any actions performed while logging is disabled are permanently 
lost and cannot be retroactively captured.

### Broader Implications

1. **Part of Larger Attacks**: This action is often part of a more extensive attack 
strategy, potentially indicating a sophisticated adversary.
2. **Indicator of Compromise**: The act of stopping CloudTrail logging is itself 
a strong indicator that an account has been compromised.
3. **Time-Sensitive Impact**: Every moment CloudTrail logging remains disabled increases 
the potential damage and loss of critical audit information.

### Identifying the Threat

StopLogging is a critical action that adversaries may use to evade detection. By 
halting the logging of their malicious activities, attackers aim to operate undetected 
within a compromised AWS environment. Identifying such behavior is important, as 
it signals an attempt to undermine the integrity of logging mechanisms, potentially 
allowing malicious activities to proceed without observation. The impact of this 
evasion tactic is significant, as it can severely hamper incident response and forensic 
investigations by obscuring the attacker's actions.

| Property | Value |
| --- | --- |
| Criticality | Low |
| Severity | Moderate incident |
| Kill chain | Defense Evasion |
| Surface | AWS, AWS::Compute::EC2 |
| ATT&CK | [`T1562.008`](https://attack.mitre.org/techniques/T1562/008) Impair Defenses: Disable or Modify Cloud Logs |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Low**. A Low priority incident is unlikely to affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor requires authenticated access with permissions 
cloudtrail:StopLogging to execute the StopLogging API call.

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
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Impairement<br>Lose Capabilities | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery.<br>Vector execution will remove key functions to the organization, which will not be easily circumvented. Most day-to-day is heavily impaired, but processes can reorganize at a loss. |
| Leverage | Log tampering<br>Modify configuration<br>Repudiation | Log tampering or modification<br>Modify configuration or services<br>Threat action aimed at performing prohibited operations in a system that lacks the ability to trace the operations. |
| Viability | Unlikely | Improbable (improbably) - 20-45% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| AWS | Amazon Web Services cloud platform |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1562.008`](https://attack.mitre.org/techniques/T1562/008) | Impair Defenses: Disable or Modify Cloud Logs | Defense Evasion | *No rule* | An adversary may disable or modify cloud logging capabilities and integrations to limit what data is collected on their activities and avoid detection. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://securitylabs.datadoghq.com/cloud-security-atlas/attacks/stopping-cloudtrail-trail/](https://securitylabs.datadoghq.com/cloud-security-atlas/attacks/stopping-cloudtrail-trail/) |
| Public | 2 | [https://research.splunk.com/cloud/0b78a8f9-1d31-4d23-85c8-56ad13d5b4c1/](https://research.splunk.com/cloud/0b78a8f9-1d31-4d23-85c8-56ad13d5b4c1/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d370aaea-c3e5-4d58-a6c9-3d1a7ffe50e3` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2024-10-31` |
| Modified | `2024-10-31` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
