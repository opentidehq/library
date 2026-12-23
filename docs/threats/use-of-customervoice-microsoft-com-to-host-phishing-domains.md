[Catalogue](../README.md) / [Threat vectors](README.md)

# Use of customervoice.microsoft.com to host Phishing domains

*Threat vector · `threat::1.0` · version 1 · modified 2022-10-25 · TLP:CLEAR*

This threat vector is based on real phishing domains built and utilized by
a real, still unknown threat actor. The subdomain 
customervoice.microsoft.com should be blocked on forward proxies by most 
organizations, unless they have legit reasons to have traffic to this, and
legit traffic going there.

| Property | Value |
| --- | --- |
| Criticality | Low |
| Severity | Localised incident |
| Kill chain | Delivery |
| Surface | Windows, Windows::Desktop |
| ATT&CK | [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) Phishing: Spearphishing Link<br>[`T1566.003`](https://attack.mitre.org/techniques/T1566/003) Phishing: Spearphishing via Service |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Low**. A Low priority incident is unlikely to affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Phishing email or message sent another way with a link that includes 
the real microsoft.com domain as customervoice.microsoft.com

**Kill chain** (phase 3 of 18, stage Initial Foothold): Reconnaissance → Weaponization → **Delivery** → Social Engineering → Exploitation …

```mermaid
flowchart TB
    accTitle: Kill-chain position
    accDescr: The threat's own phase, and the phases of the threats chained to it.
    subgraph lane1["Initial Foothold"]
        direction LR
        kc1(["Reconnaissance"])
        kc2(["Weaponization"])
        kc3(["Delivery<br>this threat"])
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
    class kc3 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc3 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Identity Theft<br>Reputational Damages<br>Operating costs<br>Data Breach<br>Legal and regulatory | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Damages to the organization public view may be achieved by using directly the access gained, or indirectly with data gathered.<br>Increased operating costs<br>Non-public information has been accessed from the outside, and successfully extracted.<br>Legal and regulatory costs |
| Leverage | Software installation<br>Information Disclosure<br>Dwelling<br>Infrastructure Compromise | Software installation or code modification<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Almost certain | Nearly certain - 95-99% |
| Kill chain | Delivery | Techniques resulting in the transmission of a weaponized object to the targeted environment. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1566.002`](https://attack.mitre.org/techniques/T1566/002) | Phishing: Spearphishing Link | Initial Access | *No rule* | Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. |
| [`T1566.003`](https://attack.mitre.org/techniques/T1566/003) | Phishing: Spearphishing via Service | Initial Access | *No rule* | Adversaries may send spearphishing messages via third-party services in an attempt to gain access to victim systems. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://twitter.com/gossithedog/status/1583728676075495424?s=43&t=936wMjmog0hEXuMjeUHhSQ](https://twitter.com/gossithedog/status/1583728676075495424?s=43&t=936wMjmog0hEXuMjeUHhSQ) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `cef11e0a-32c7-46c6-8c9c-667d0f1055e2` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-10-25` |
| Modified | `2022-10-25` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
