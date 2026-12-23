[Catalogue](../README.md) / [Threat vectors](README.md)

# Client-controlled session state authentication bypass

*Threat vector · `threat::1.0` · version 2 · modified 2026-05-04 · TLP:CLEAR*

An adversary bypasses authentication or authorisation by injecting or modifying client-controlled
session state in HTTP requests. The application treats cookies, Authorization headers, or other
request variables as trusted authentication context even when values are arbitrary, unsigned, or
user-controlled.

Typical vulnerable logic checks whether a value is present, whether a simple string equals an
expected flag such as Login=true, or whether an identifier such as AppUsername=Admin is supplied.
The server does not verify that the value was issued by the application, bound to a server-side
session, signed, protected by HMAC, or validated as a JWT or equivalent token. As a result, a
crafted request can be treated as an authenticated or privileged session.

Exploitation is low complexity. The adversary compares behaviour with no cookies or headers,
then resends the same request with injected or modified values. Indicators include access granted
after arbitrary values are supplied, privilege changes after cookie modification, or different
protected content returned based only on client-controlled values. The issue can be systemic
because the same flawed session handling is reused across endpoints, roles, or application modules.

The threat should be confirmed by before/after request evidence showing authentication bypass,
authorisation bypass, or privilege escalation through crafted cookies or headers. Severity depends
on whether the trusted fields represent identity, role, login state, or access flags, and on the
breadth of affected endpoints.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Exploitation |
| Surface | Web Servers, Application Layer::HTTP, OAuth / OIDC |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** External web applications that derive authentication or authorisation state from client-supplied
cookies, Authorization headers, or other request variables without strong server-side validation.
The vulnerable terrain may be shared middleware or framework logic rather than a single
endpoint. The server accepts the presence of values, simple strings, usernames, role flags, or
fabricated bearer values instead of verifying cryptographic integrity, server-issued session
binding, token signature, expiry, and privilege state.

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
| Leverage | Spoofing<br>Elevation of privilege<br>Information Disclosure | Threat action aimed at accessing and use of another user’s credentials, such as username and password.<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Exploitation | Techniques to exploit vulnerabilities in systems that may, amongst others, result in code execution. |

## Surface

| Surface | Description |
| --- | --- |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Client-controlled session state authentication bypass
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr1{{"Client-controlled session<br>state authentication<br>bypass"}}
        thr2{{"Unauthorized account<br>provisioning via exposed<br>registration flow"}}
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
    thr1 -.->|"enabled"| thr2
    thr2 <-.->|"synergize"| thr3
    thr1 <-.->|"synergize"| thr4
    thr1 <-.->|"synergize"| thr5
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
| `synergize` | [Pass-the-cookie Attack](pass-the-cookie-attack.md) | support | Both vectors abuse web session trust. Pass-the-cookie reuses a valid stolen session token, while this vector fabricates or alters weak client-controlled session values. Detection and hardening should therefore consider cookie and header integrity together. |
| `synergize` | [Late access control enforcement via redirect body leakage](late-access-control-enforcement-via-redirect-body-leakage.md) | support | Both vectors expose systemic web access-control failures. Differential HTTP testing across unauthenticated, injected, and modified state can reveal either leaked protected content or client-controlled authentication decisions. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Client-controlled session state authentication bypass
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Client-controlled session<br>state authentication<br>bypass"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect acceptance of<br>forged web session context"])
    end
    subgraph lane3["Signals"]
        sig1(("Fabricated session value<br>grants protected access"))
        sig2(("Client-side role or<br>identity claim changes<br>authorisation outcome"))
        sig3(("Session variable probing<br>across protected routes"))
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
| Objective | [Detect acceptance of forged web session context](../objectives/detect-acceptance-of-forged-web-session-context.md) | Downstream |
| Signal | [Client-side role or identity claim changes authorisation outcome](../objectives/detect-acceptance-of-forged-web-session-context.md#client-side-role-or-identity-claim-changes-authorisation-outcome) | Downstream |
| Signal | [Fabricated session value grants protected access](../objectives/detect-acceptance-of-forged-web-session-context.md#fabricated-session-value-grants-protected-access) | Downstream |
| Signal | [Session variable probing across protected routes](../objectives/detect-acceptance-of-forged-web-session-context.md#session-variable-probing-across-protected-routes) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://owasp.org/Top10/A01_2021-Broken_Access_Control/](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| Public | 2 | [https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) |
| Public | 3 | [https://cwe.mitre.org/data/definitions/565.html](https://cwe.mitre.org/data/definitions/565.html) |
| Public | 4 | [https://cwe.mitre.org/data/definitions/287.html](https://cwe.mitre.org/data/definitions/287.html) |
| Public | 5 | [https://cwe.mitre.org/data/definitions/602.html](https://cwe.mitre.org/data/definitions/602.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `38adba1e-0961-4417-bd84-33fa9c42439f` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2026-05-04` |
| Modified | `2026-05-04` |
| TLP | clear (`TLP:CLEAR`) |
| Contributors | Hold Security Threat Research |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
