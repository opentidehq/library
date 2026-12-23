[Catalogue](../README.md) / [Threat vectors](README.md)

# Unauthorized account provisioning via exposed registration flow

*Threat vector · `threat::1.0` · version 2 · modified 2026-05-04 · TLP:CLEAR*

An adversary provisions an unauthorised account through exposed registration or account lifecycle
endpoints despite intended onboarding restrictions. The application may hide or remove the
registration UI, but backend routes such as /register, /signup, API registration endpoints,
password reset, or token issuance flows remain active and insufficiently gated.

The flawed workflow creates an account object before approval, invite validation, or domain
eligibility is enforced. Approval may be implemented only as a notification to a reviewer or a
manual delete process rather than as a blocking state transition. Once the account exists, related
flows may allow password reset, login, or token issuance for the unapproved account. Depending on
default role assignment and access checks, the adversary may gain partial or full access to the
application UI or APIs.

Detection and validation require replaying the lifecycle end to end: submit a registration request,
confirm account creation before approval, attempt password reset, and test whether a session or
token can be issued. The exposure may be systemic across deployments because registration paths
and account-state checks are reused across environments, cloud-hosted instances, or tenants.

The vector enables bypass of onboarding controls, internal enumeration from a trusted application
context, and a foothold for additional abuse. Severity should be finalised from evidence of the
endpoint, request and response pairs, reset behaviour, token issuance, and access level achieved.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Exploitation |
| Surface | Web Servers, Application Layer::HTTP, Entra ID |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application<br>[`T1136`](https://attack.mitre.org/techniques/T1136) Create Account |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** External web applications with registration, signup, password-reset, or token issuance endpoints
that remain reachable even when the user interface is hidden or onboarding is intended to be
invite-only, partner-only, domain-restricted, or approval-based. The weak terrain is account
lifecycle logic where account records are created before approval is enforced and downstream
authentication, password reset, or session issuance does not consistently check approval state.

**Kill chain** (phase 5 of 18, stage Initial Foothold): … Delivery → Social Engineering → **Exploitation** → Persistence → Defense Evasion …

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
        kc5(["Exploitation<br>this threat"])
        kc6(["Persistence<br>Local user account added"])
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution"])
        kc13(["Credential Access<br>Pass-the-cookie Attack +2"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>Late access control<br>enforcement via redirect<br>body leakage"])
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
    class kc5 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc5 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc6,kc13,kc15 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach<br>Identity Theft<br>Business disruption<br>Legal and regulatory | Non-public information has been accessed from the outside, and successfully extracted.<br>Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption<br>Legal and regulatory costs |
| Leverage | New Accounts<br>Elevation of privilege<br>Information Disclosure | Ability to create new arbitrary user accounts.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Entra ID | Microsoft Entra ID (formerly Azure Active Directory) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1136`](https://attack.mitre.org/techniques/T1136) | Create Account | Persistence | *No rule* | Adversaries may create an account to maintain access to victim systems. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Unauthorized account provisioning via exposed registration flow
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr1{{"Unauthorized account<br>provisioning via exposed<br>registration flow"}}
        thr2{{"Client-controlled session<br>state authentication<br>bypass"}}
    end
    subgraph lane2["Persistence"]
        thr3{{"Local user account added"}}
    end
    subgraph lane3["Credential Access"]
        thr4{{"Pass-the-cookie Attack"}}
        thr6{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr7{{"MFA Bypass Techniques"}}
    end
    subgraph lane4["Collection"]
        thr5{{"Late access control<br>enforcement via redirect<br>body leakage"}}
    end
    thr2 -.->|"enabled"| thr1
    thr1 <-.->|"synergize"| thr3
    thr2 <-.->|"synergize"| thr4
    thr2 <-.->|"synergize"| thr5
    thr6 -->|"precedes"| thr4
    thr7 ==>|"implemented"| thr4
    thr7 ==>|"implemented"| thr6
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

### Chaining relations

| Relation | Threat vector | Family | Meaning |
| --- | --- | --- | --- |
| `enabling` | [Client-controlled session state authentication bypass](client-controlled-session-state-authentication-bypass.md) | support | Client-controlled session-state trust can allow an unapproved or partially provisioned account to become usable by bypassing the server-side approval state that should block authentication or token issuance. |
| `synergize` | [Local user account added](local-user-account-added.md) | support | Both vectors involve unauthorised account creation, but at different layers. This vector is a web-application business-logic failure, while the linked vector covers host-local account creation after administrative compromise. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Unauthorized account provisioning via exposed registration flow
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Unauthorized account<br>provisioning via exposed<br>registration flow"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect premature account<br>activation and restricted<br>onboarding bypass"])
    end
    subgraph lane3["Signals"]
        sig1(("Account created without<br>required invitation or<br>approval context"))
        sig2(("Authentication material<br>issued while account<br>approval is pending"))
        sig3(("Pre-approval account<br>accesses restricted<br>application resources"))
    end
    thr1 --> obj1
    obj1 --> sig1
    obj1 --> sig2
    obj1 --> sig3
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef objective fill:#fff4e5,stroke:#b54708,color:#3d1d02
    classDef signal fill:#eaf2fd,stroke:#1d4ed8,color:#0b1f4d
    classDef focus stroke-width:3px
    class thr1 threat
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
| Objective | [Detect premature account activation and restricted onboarding bypass](../objectives/detect-premature-account-activation-and-restricted-onboarding-bypass.md) | Downstream |
| Signal | [Account created without required invitation or approval context](../objectives/detect-premature-account-activation-and-restricted-onboarding-bypass.md#account-created-without-required-invitation-or-approval-context) | Downstream |
| Signal | [Authentication material issued while account approval is pending](../objectives/detect-premature-account-activation-and-restricted-onboarding-bypass.md#authentication-material-issued-while-account-approval-is-pending) | Downstream |
| Signal | [Pre-approval account accesses restricted application resources](../objectives/detect-premature-account-activation-and-restricted-onboarding-bypass.md#pre-approval-account-accesses-restricted-application-resources) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://owasp.org/Top10/A01_2021-Broken_Access_Control/](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| Public | 2 | [https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) |
| Public | 3 | [https://cwe.mitre.org/data/definitions/306.html](https://cwe.mitre.org/data/definitions/306.html) |
| Public | 4 | [https://cwe.mitre.org/data/definitions/287.html](https://cwe.mitre.org/data/definitions/287.html) |
| Public | 5 | [https://cwe.mitre.org/data/definitions/284.html](https://cwe.mitre.org/data/definitions/284.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `3d7dada6-5f9d-4f67-952e-faa2ab794fde` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2026-05-04` |
| Modified | `2026-05-04` |
| TLP | clear (`TLP:CLEAR`) |
| Contributors | Hold Security Threat Research |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
