[Catalogue](../README.md) / [Threat vectors](README.md)

# Switching off forced signed commits for GitHub repository

*Threat vector · `threat::1.0` · version 1 · modified 2022-11-28 · TLP:CLEAR*

Development and DevOps teams may turn on signed commits to ensure that an 
attacker cannot commit code to a code repository of an organization by 
merely succesfully stealing an OAuth token of a developer. With forced 
commits, the attacker will be blocked from committing code changes to a
repository, essentially limiting the attacker from attaining lateral 
movement or similar objectives, unless the attacker turns off the forced 
commit policy.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Localised incident |
| Kill chain | Defense Evasion |
| Surface | Code Repositories::GitHub, Azure, Code Repositories, Development::CI/CD, Remote Access |
| ATT&CK | [`T1562`](https://attack.mitre.org/techniques/T1562) Impair Defenses |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires a GitHub organization, either as SaaS or as an on-prem GitHub 
instance. Attacker requires admin credentials to change the setting or 
an exploit to bypass authentication or similar.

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
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Impairement | Incapacitation of a particular key system that will cause disruptions in day-to-day operations, and eventually service delivery. |
| Leverage | Dwelling<br>Infrastructure Compromise<br>Modify configuration | Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Modify configuration or services |
| Viability | Unlikely | Improbable (improbably) - 20-45% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Code Repositories::GitHub | GitHub source code hosting and collaboration |
| Azure | Microsoft Azure cloud platform |
| Code Repositories | Source code hosting and version control platforms |
| Development::CI/CD | Continuous integration and continuous delivery platforms |
| Remote Access | Remote access solutions (non-VPN) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1562`](https://attack.mitre.org/techniques/T1562) | Impair Defenses | Defense Evasion | *No rule* | Adversaries may maliciously modify components of a victim environment in order to hinder or disable defensive mechanisms. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits) |
| Public | 2 | [https://github.com/github/safe-settings](https://github.com/github/safe-settings) |
| Public | 3 | [https://www.gpg4win.org/](https://www.gpg4win.org/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `cd1baed8-3ea8-42e1-a27d-9da9ddb2f5b8` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-11-28` |
| Modified | `2022-11-28` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
