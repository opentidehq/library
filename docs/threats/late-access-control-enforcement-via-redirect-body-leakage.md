[Catalogue](../README.md) / [Threat vectors](README.md)

# Late access control enforcement via redirect body leakage

*Threat vector · `threat::1.0` · version 2 · modified 2026-05-04 · TLP:CLEAR*

An adversary exploits a broken access control pattern in a web application
where the server constructs and includes the full rendered page content in
the HTTP response body before enforcing authentication or authorisation
checks. When the access control check fails, the server issues an HTTP 302
Found redirect response with a Location header pointing to a login or error
page — however, the response body still contains the complete protected page
content.

Standard web browsers automatically follow the redirect and do not display
the body content to the user, masking the data leakage. However, an attacker
using HTTP clients that do not follow redirects (e.g. curl, Burp Suite, or
custom scripts) can intercept and read the full protected content from the
redirect response body.

This vulnerability affects authenticated and role-restricted web pages in a
pattern-based manner, meaning it is not isolated to a single endpoint but
rather stems from a systemic flaw in the application's access control
enforcement architecture. The root cause is a late enforcement model where
the application constructs the complete response — including sensitive data —
before determining whether the requesting user is authorised to view it.

Exploitation is trivial once the pattern is discovered: the adversary simply
sends HTTP requests to protected endpoints and inspects the response bodies
of 302 redirect responses. No authentication tokens, session cookies, or
special headers are required. The attack can be automated to enumerate and
exfiltrate content from all affected endpoints systematically.

This aligns with OWASP Top 10 A01:2021 Broken Access Control and CWE-284
Improper Access Control. The vulnerability represents a fundamental flaw in
the application's security architecture rather than a simple misconfiguration.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Substantial incident |
| Kill chain | Collection |
| Surface | Web Servers, Application Layer::HTTP |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |
| Detection coverage | 1 objective, 0 rules |

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A web application that performs access control checks late in the request
processing pipeline, after the response body has already been constructed.
The application must use HTTP redirects (typically 302 Found) for access
control enforcement rather than blocking the request outright or returning
a minimal error response. The response body includes the full rendered
protected page content alongside the redirect Location header. This pattern
typically arises in framework-level middleware or filter configurations where
page rendering occurs before authentication and authorisation gates are
evaluated. The vulnerability is systemic rather than endpoint-specific,
affecting multiple authenticated or role-restricted routes that share the
same flawed request processing pipeline.

**Kill chain** (phase 15 of 18, stage Action on Objectives): … Credential Access → Lateral Movement → **Collection** → Exfiltration → Impact …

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
        kc5(["Exploitation<br>Client-controlled session<br>state authentication<br>bypass"])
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
        kc13(["Credential Access<br>Pass-the-cookie Attack +2"])
        kc14(["Lateral Movement"])
    end
    subgraph lane3["Action on Objectives"]
        direction LR
        kc15(["Collection<br>this threat"])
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
    class kc15 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc15 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5,kc13 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Substantial incident | A cyber attack which has a serious impact on a medium-sized organisation, or which poses a considerable risk to a large organisation or wider / local government. |
| Impact | Data Breach<br>IP Loss | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| Web Servers | HTTP servers and reverse proxies |
| Application Layer::HTTP | Hypertext Transfer Protocol |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Late access control enforcement via redirect body leakage
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr2{{"Client-controlled session<br>state authentication<br>bypass"}}
    end
    subgraph lane2["Credential Access"]
        thr3{{"Pass-the-cookie Attack"}}
        thr4{{"Adversary in the Middle<br>phishing sites to bypass<br>MFA"}}
        thr5{{"MFA Bypass Techniques"}}
    end
    subgraph lane3["Collection"]
        thr1{{"Late access control<br>enforcement via redirect<br>body leakage"}}
    end
    thr2 <-.->|"synergize"| thr1
    thr2 <-.->|"synergize"| thr3
    thr4 -->|"precedes"| thr3
    thr5 ==>|"implemented"| thr3
    thr5 ==>|"implemented"| thr4
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition; dotted line = support.

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Late access control enforcement via redirect body leakage
    accDescr: Threat vectors on the left are detected by the objectives, signals and rules to their right.
    subgraph lane1["Threat vectors"]
        thr1{{"Late access control<br>enforcement via redirect<br>body leakage"}}
    end
    subgraph lane2["Detection objectives"]
        obj1(["Detect protected content<br>in abnormal redirect<br>responses"])
    end
    subgraph lane3["Signals"]
        sig1(("Large 302 response body on<br>protected route"))
        sig2(("Restricted route<br>enumeration through<br>repeated redirects"))
        sig3(("Redirect body differs from<br>expected unauthenticated<br>template"))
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
| Objective | [Detect protected content in abnormal redirect responses](../objectives/detect-protected-content-in-abnormal-redirect-responses.md) | Downstream |
| Signal | [Large 302 response body on protected route](../objectives/detect-protected-content-in-abnormal-redirect-responses.md#large-302-response-body-on-protected-route) | Downstream |
| Signal | [Redirect body differs from expected unauthenticated template](../objectives/detect-protected-content-in-abnormal-redirect-responses.md#redirect-body-differs-from-expected-unauthenticated-template) | Downstream |
| Signal | [Restricted route enumeration through repeated redirects](../objectives/detect-protected-content-in-abnormal-redirect-responses.md#restricted-route-enumeration-through-repeated-redirects) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://owasp.org/Top10/A01_2021-Broken_Access_Control/](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| Public | 2 | [https://cwe.mitre.org/data/definitions/284.html](https://cwe.mitre.org/data/definitions/284.html) |
| Public | 3 | [https://portswigger.net/web-security/access-control](https://portswigger.net/web-security/access-control) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `0663c192-cdeb-49a2-994c-4cc8e98f764e` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2026-03-30` |
| Modified | `2026-05-04` |
| TLP | clear (`TLP:CLEAR`) |
| Contributors | Hold Security Threat Research |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
