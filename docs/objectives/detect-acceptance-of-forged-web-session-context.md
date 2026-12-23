[Catalogue](../README.md) / [Detection objectives](README.md)

# Detect acceptance of forged web session context

*Detection objective · `objective::1.0` · version 3 · modified 2026-05-04 · TLP:CLEAR*

Detect cases where an application accepts caller-supplied state as an authentication or privilege
context. The detection capability focuses on evidence that fabricated cookies, headers, or request
variables change the server-side decision from unauthenticated to authenticated or from lower to
higher privilege. It intentionally abstracts away from the exact TVM wording and frames what SOC,
application security, and continuous assurance controls need to observe.

| Property | Value |
| --- | --- |
| Priority | High |
| Type | Threat |
| Composition | Combined |
| Investment | Moderate |
| Threats addressed | [Client-controlled session state authentication bypass](../threats/client-controlled-session-state-authentication-bypass.md) |
| Signals | 3 signals |
| Detection rules | 0 rules |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application |

> [!WARNING]
> 3 of 3 signals have no implementing rule yet: *Fabricated session value grants protected access*, *Client-side role or identity claim changes authorisation outcome*, *Session variable probing across protected routes*.

**On this page:** [Composition](#composition) · [Threats addressed](#threats-addressed) · [Signals](#signals) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Composition

**Combined**: All signals triggered for any entity can be grouped in a single signal. This may be extremely useful to identify pan-environment compromises.

Combine controlled validation findings with production telemetry. A single crafted-value success
can confirm exposure during testing, while production monitoring should focus on suspicious state
names, repeated state probing, and mismatches between claimed client attributes and server-side
principal resolution. Correlate by source IP, route, cookie/header name, session, claimed identity,
and resolved server-side account.

## Threats addressed

| Threat vector | Criticality | Kill chain |
| --- | --- | --- |
| [Client-controlled session state authentication bypass](../threats/client-controlled-session-state-authentication-bypass.md) | High | Exploitation |

## Signals

| Signal | Severity | Methodology | Effort | Rules | Platforms and status |
| --- | --- | --- | --- | --- | --- |
| [Fabricated session value grants protected access](#fabricated-session-value-grants-protected-access) | High | Heuristic | 5 | *None yet* | - |
| [Client-side role or identity claim changes authorisation outcome](#client-side-role-or-identity-claim-changes-authorisation-outcome) | Critical | Behavioural | 6 | *None yet* | - |
| [Session variable probing across protected routes](#session-variable-probing-across-protected-routes) | Medium | Frequency Analysis | 4 | *None yet* | - |

### Fabricated session value grants protected access

Alert when controlled validation shows a protected endpoint returning successful access after a
fabricated cookie, Authorization header, or request variable is supplied. Required comparison
fields include request path, method, injected state name, response status, response size or body
fingerprint, and authentication outcome for both baseline and injected-state requests. Store
state values only as masked labels or approved test artefacts.
Triage by confirming there is no corresponding server-issued session, signed token, or login
event that legitimately explains the successful response.

- **Data:** Partial. Requires an approved DAST, synthetic validation, or application security test harness capable of replaying requests with and without selected cookies or headers. Production logs should provide request path, response status, authentication outcome, and cookie/header names; raw values should be masked or omitted unless explicitly approved.
- **Entities:** IP Address, URL, Session, API Call
- **Implemented by:** *no rule yet*
- **UUID:** `9ba566b6-bfed-4059-bdb1-50bb3cac3c29`

### Client-side role or identity claim changes authorisation outcome

Alert when modifying a client-controlled identity, username, role, or feature flag changes the
authorisation decision for the same route and source context. Required fields include claimed
client attribute name, resolved server-side principal, route, response status, access decision,
and timestamp. Tune by allow-listing expected signed token claims and focusing on unsigned
cookies, plain-text headers, or application variables that should never control privilege.
Triage by comparing the claimed client-side identity or role against the server-side resolved
principal and expected authorisation policy for the route.

- **Data:** Partial. Requires application logs that expose both claimed client-side attributes and resolved server-side identity/role, or controlled validation records that capture the same comparison. Cookie and header values should be redacted; retain field names, decision changes, and non-sensitive fingerprints.
- **Entities:** Session, Authentication, Account, URL
- **Implemented by:** *no rule yet*
- **UUID:** `9bfe87d7-c197-4893-b7e1-829ab6d1fcf5`

### Session variable probing across protected routes

Alert on repeated attempts to discover accepted session variables by trying many cookie or
header names and simple values across protected routes. Useful fields include source IP, URL,
cookie/header names, response status, user-agent, and time window. Tune out legitimate browsers
by focusing on high counts of distinct state names, tooling user-agents, and repeated 401/403 to
200 response transitions without a corresponding login event.
As a starting point, investigate sources that try multiple authentication-like cookie or header
names across protected routes in a short window, especially when followed by successful access.

- **Data:** Partial. Requires request header and cookie names, source IP, URL path, response status, user-agent, and timestamps from WAF, proxy, API gateway, or application logs. Header values can be masked; field names and response outcomes are sufficient for this signal.
- **Entities:** IP Address, URL, Session, API Call
- **Implemented by:** *no rule yet*
- **UUID:** `7ff9ea94-7bf4-4df5-83f1-7d3dc0174653`

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Detect acceptance of forged web session context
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
    class obj1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Threat | [Client-controlled session state authentication bypass](../threats/client-controlled-session-state-authentication-bypass.md) | Upstream |
| Signal | [Client-side role or identity claim changes authorisation outcome](detect-acceptance-of-forged-web-session-context.md#client-side-role-or-identity-claim-changes-authorisation-outcome) | Downstream |
| Signal | [Fabricated session value grants protected access](detect-acceptance-of-forged-web-session-context.md#fabricated-session-value-grants-protected-access) | Downstream |
| Signal | [Session variable probing across protected routes](detect-acceptance-of-forged-web-session-context.md#session-variable-probing-across-protected-routes) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://owasp.org/Top10/A01_2021-Broken_Access_Control/](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| Public | 2 | [https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) |
| Public | 3 | [https://cwe.mitre.org/data/definitions/565.html](https://cwe.mitre.org/data/definitions/565.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `d4c509d7-f9ab-452a-a91d-4da040095414` |
| Schema | `objective::1.0` |
| Version | `3` |
| Created | `2026-05-04` |
| Modified | `2026-05-04` |
| TLP | clear (`TLP:CLEAR`) |
| Contributors | Hold Security Threat Research |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
