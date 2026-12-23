[Catalogue](../README.md) / [Detection objectives](README.md)

# Detect protected content in abnormal redirect responses

*Detection objective · `objective::1.0` · version 3 · modified 2026-05-04 · TLP:CLEAR*

Identify access-control defects where redirect responses carry more content than a redirect
should reasonably contain. This objective is not a one-to-one restatement of the upstream threat
vector; it defines the detection capability around abnormal HTTP response semantics, protected
route access patterns, and differential validation of unauthenticated requests. The capability is
useful for reverse proxies, WAFs, API gateways, and synthetic validation jobs that can observe
response status, size, headers, and route sensitivity.

| Property | Value |
| --- | --- |
| Priority | High |
| Type | Threat |
| Composition | Combined |
| Investment | Moderate |
| Threats addressed | [Late access control enforcement via redirect body leakage](../threats/late-access-control-enforcement-via-redirect-body-leakage.md) |
| Signals | 3 signals |
| Detection rules | 0 rules |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |

> [!WARNING]
> 3 of 3 signals have no implementing rule yet: *Large 302 response body on protected route*, *Restricted route enumeration through repeated redirects*, *Redirect body differs from expected unauthenticated template*.

**On this page:** [Composition](#composition) · [Threats addressed](#threats-addressed) · [Signals](#signals) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Composition

**Combined**: All signals triggered for any entity can be grouped in a single signal. This may be extremely useful to identify pan-environment compromises.

Combine response-shape anomalies with request context. Oversized 302 responses are a strong
exposure indicator, but confidence increases when the same source repeatedly probes restricted
routes or when controlled validation confirms that body content differs materially from a normal
login redirect. Correlate on source IP, requested URL, route sensitivity, response status, body
byte count, and follow-up requests.

## Threats addressed

| Threat vector | Criticality | Kill chain |
| --- | --- | --- |
| [Late access control enforcement via redirect body leakage](../threats/late-access-control-enforcement-via-redirect-body-leakage.md) | High | Collection |

## Signals

| Signal | Severity | Methodology | Effort | Rules | Platforms and status |
| --- | --- | --- | --- | --- | --- |
| [Large 302 response body on protected route](#large-302-response-body-on-protected-route) | High | Anomaly | 3 | *None yet* | - |
| [Restricted route enumeration through repeated redirects](#restricted-route-enumeration-through-repeated-redirects) | Medium | Frequency Analysis | 4 | *None yet* | - |
| [Redirect body differs from expected unauthenticated template](#redirect-body-differs-from-expected-unauthenticated-template) | High | Heuristic | 5 | *None yet* | - |

### Large 302 response body on protected route

Alert when an HTTP 302 response from an authenticated or role-restricted route has an unusually
large response body. Required fields include request path, response status, response body bytes
or Content-Length, source IP, user/session state if present, and route classification. Tune the
threshold against known login redirects and application-specific templates; a practical starting
point is to alert on 302 responses whose body size is above the normal redirect baseline for the
same application or route family.
Triage by confirming route sensitivity, comparing against normal redirect templates, and
capturing minimal request/response evidence for the application owner without storing protected
body content.

- **Data:** Partial. Requires web server, reverse proxy, WAF, API gateway, or load balancer logs that record status code and response body size. Route sensitivity metadata or a maintained list of protected URL patterns improves fidelity. Response bodies should not be logged in production unless a controlled validation process explicitly permits capture.
- **Entities:** Network Connection, URL, IP Address
- **Implemented by:** *no rule yet*
- **UUID:** `f798884c-46ea-424c-9958-45f2c4f8110a`

### Restricted route enumeration through repeated redirects

Alert when a source repeatedly requests distinct authenticated or role-restricted URLs and
receives 302 redirects without completing a normal authentication flow. Required fields include
source IP, request path, response status, user-agent, redirect Location, and timestamp. Tune out
normal unauthenticated browsing by requiring multiple distinct protected paths, no successful
login event for the same source/session, or abnormal tooling indicators.
As a non-normative starting point, investigate three or more distinct restricted routes from the
same source within a short window when no successful authentication event follows.

- **Data:** Partial. Requires web, WAF, or proxy logs that include client IP, URL path, response status, user-agent, and timestamp. Authentication events or session telemetry improve tuning by distinguishing legitimate login redirects from automated probing.
- **Entities:** IP Address, URL, Network Connection
- **Implemented by:** *no rule yet*
- **UUID:** `0770d2a4-9299-46d7-93f2-c3fff68aad26`

### Redirect body differs from expected unauthenticated template

Use controlled synthetic checks to compare unauthenticated requests to protected routes against
a known-safe redirect template. Alert when the response body contains route-specific strings,
tables, user data markers, internal navigation elements, or other protected-page artefacts
rather than the expected minimal redirect body. This is a continuous assurance signal rather
than a production log-only signal.
Triage by comparing the body fingerprint against the approved unauthenticated redirect template
and validating that any exposed markers map to protected application content.

- **Data:** Partial. Requires an approved synthetic testing harness or DAST process that can issue unauthenticated requests without following redirects and compare status, headers, body length, and selected non-sensitive content fingerprints. Store only hashes, fingerprints, or minimal excerpts needed to prove exposure.
- **Entities:** URL, Session, API Call
- **Implemented by:** *no rule yet*
- **UUID:** `077ee487-7694-4ed5-9a83-5ed36b4f31c5`

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Detect protected content in abnormal redirect responses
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
    class obj1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Threat | [Late access control enforcement via redirect body leakage](../threats/late-access-control-enforcement-via-redirect-body-leakage.md) | Upstream |
| Signal | [Large 302 response body on protected route](detect-protected-content-in-abnormal-redirect-responses.md#large-302-response-body-on-protected-route) | Downstream |
| Signal | [Redirect body differs from expected unauthenticated template](detect-protected-content-in-abnormal-redirect-responses.md#redirect-body-differs-from-expected-unauthenticated-template) | Downstream |
| Signal | [Restricted route enumeration through repeated redirects](detect-protected-content-in-abnormal-redirect-responses.md#restricted-route-enumeration-through-repeated-redirects) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://owasp.org/Top10/A01_2021-Broken_Access_Control/](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| Public | 2 | [https://cwe.mitre.org/data/definitions/284.html](https://cwe.mitre.org/data/definitions/284.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `f8a95fcf-c5b0-4db0-bb8b-78e4edaa0544` |
| Schema | `objective::1.0` |
| Version | `3` |
| Created | `2026-03-30` |
| Modified | `2026-05-04` |
| TLP | clear (`TLP:CLEAR`) |
| Contributors | Hold Security Threat Research |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
