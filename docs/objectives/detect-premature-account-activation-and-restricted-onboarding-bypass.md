[Catalogue](../README.md) / [Detection objectives](README.md)

# Detect premature account activation and restricted onboarding bypass

*Detection objective · `objective::1.0` · version 3 · modified 2026-05-04 · TLP:CLEAR*

Detect account lifecycle control failures where an identity becomes usable before the intended
approval, invitation, or eligibility gate is complete. The capability is broader than a single
registration endpoint: it correlates account creation, approval state, password reset, token
issuance, and first resource access. This gives analysts a lifecycle view of onboarding bypass
rather than a simple route-hit alert.

| Property | Value |
| --- | --- |
| Priority | High |
| Type | Threat |
| Composition | Sequence |
| Investment | Moderate |
| Threats addressed | [Unauthorized account provisioning via exposed registration flow](../threats/unauthorized-account-provisioning-via-exposed-registration-flow.md) |
| Signals | 3 signals |
| Detection rules | 0 rules |
| ATT&CK | [`T1190`](https://attack.mitre.org/techniques/T1190) Exploit Public-Facing Application<br>[`T1136`](https://attack.mitre.org/techniques/T1136) Create Account |

> [!WARNING]
> 3 of 3 signals have no implementing rule yet: *Account created without required invitation or approval context*, *Authentication material issued while account approval is pending*, *Pre-approval account accesses restricted application resources*.

**On this page:** [Composition](#composition) · [Threats addressed](#threats-addressed) · [Signals](#signals) · [ATT&CK techniques](#attck-techniques) · [Detection coverage](#detection-coverage) · [References](#references) · [Metadata](#metadata)

## Composition

**Sequence**: Signals must be tracked across time, and correlated based on a succession of events. Particularly useful for weak signals, but which assembled over time with reinforcing signal provide a high fidelity detection - for example, anomalous logons.

Correlate account lifecycle events in order: registration attempt, account object creation,
approval or invitation state, password reset, login or token issuance, and first UI/API access.
The highest-confidence condition is a newly created account receiving reset capability, session
material, or protected resource access before its approval state permits authentication.

## Threats addressed

| Threat vector | Criticality | Kill chain |
| --- | --- | --- |
| [Unauthorized account provisioning via exposed registration flow](../threats/unauthorized-account-provisioning-via-exposed-registration-flow.md) | High | Exploitation |

## Signals

| Signal | Severity | Methodology | Effort | Rules | Platforms and status |
| --- | --- | --- | --- | --- | --- |
| [Account created without required invitation or approval context](#account-created-without-required-invitation-or-approval-context) | High | Event Search | 4 | *None yet* | - |
| [Authentication material issued while account approval is pending](#authentication-material-issued-while-account-approval-is-pending) | Critical | Event Search | 5 | *None yet* | - |
| [Pre-approval account accesses restricted application resources](#pre-approval-account-accesses-restricted-application-resources) | High | Behavioural | 5 | *None yet* | - |

### Account created without required invitation or approval context

Alert when a registration endpoint creates an account without a valid invitation, approved
domain, reviewer approval, or expected onboarding source. Required fields include account ID,
registration path, source IP, tenant/environment, invitation or approval identifier, account
state, and initial role. Tune out legitimate self-service flows by comparing with a maintained
list of public registration routes and approved domains.
Triage by confirming the expected onboarding policy for the tenant or application module and
verifying whether an invitation, reviewer action, or domain eligibility check existed.

- **Data:** Partial. Requires application audit logs for registration attempts, account-created events, approval records, invitation records, source IP, request path, tenant or environment, and initial role. API gateway or web logs help identify direct backend access when the UI is hidden.
- **Entities:** Account, IP Address, URL, API Call
- **Implemented by:** *no rule yet*
- **UUID:** `7f6d1aae-c807-42fb-8734-4d3c6c4e9670`

### Authentication material issued while account approval is pending

Alert when password reset, login, session creation, or token issuance succeeds for an account
whose lifecycle state is pending, unapproved, unverified, pending invitation validation, or
otherwise not allowed to authenticate. Required fields include account ID, lifecycle state at
decision time, reset outcome, token/session identifier, source IP, and timestamp. This is the
principal signal that a provisioned but unapproved account has become usable.
Triage by preserving the account lifecycle state at decision time and confirming whether the
password reset, login, or token service incorrectly ignored that state.

- **Data:** Partial. Requires identity, application, and token service logs with account state at decision time, reset request outcome, token issuance outcome, session creation, source IP, user identifier, and timestamps. Correlation must preserve historical account state, not only current state.
- **Entities:** Account, Authentication, Token, Session
- **Implemented by:** *no rule yet*
- **UUID:** `d5906e6c-0f66-4dd6-8add-216a90b2b1f2`

### Pre-approval account accesses restricted application resources

Alert when a newly created account accesses UI pages or APIs before approval, invitation
validation, or domain eligibility checks are complete. Required fields include account ID,
account creation time, approval state, request path, response status, role, source IP, and
first-access timestamp. Prioritise access to restricted modules, internal data, administrative
paths, or endpoints that should require an established trusted account.
Triage by comparing first-access time with approval and activation timestamps, then assessing
which data or functions were exposed before the account became eligible.

- **Data:** Partial. Requires account lifecycle events, authentication events, web or API access logs, account approval state, role assignment, request path, response status, and source IP. The detection should compare first resource access with approval or activation timestamps.
- **Entities:** Account, URL, API Call, Session
- **Implemented by:** *no rule yet*
- **UUID:** `958eeed6-43f6-43c8-8bb9-96397aab29a1`

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1190`](https://attack.mitre.org/techniques/T1190) | Exploit Public-Facing Application | Initial Access | *No rule* | Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. |
| [`T1136`](https://attack.mitre.org/techniques/T1136) | Create Account | Persistence | *No rule* | Adversaries may create an account to maintain access to victim systems. |

## Detection coverage

```mermaid
flowchart LR
    accTitle: Detection coverage of Detect premature account activation and restricted onboarding bypass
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
    class obj1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; stadium = detection objective; circle = detection signal; bold outline = this page.

### Related objects

| Type | Object | Direction |
| --- | --- | --- |
| Threat | [Unauthorized account provisioning via exposed registration flow](../threats/unauthorized-account-provisioning-via-exposed-registration-flow.md) | Upstream |
| Signal | [Account created without required invitation or approval context](detect-premature-account-activation-and-restricted-onboarding-bypass.md#account-created-without-required-invitation-or-approval-context) | Downstream |
| Signal | [Authentication material issued while account approval is pending](detect-premature-account-activation-and-restricted-onboarding-bypass.md#authentication-material-issued-while-account-approval-is-pending) | Downstream |
| Signal | [Pre-approval account accesses restricted application resources](detect-premature-account-activation-and-restricted-onboarding-bypass.md#pre-approval-account-accesses-restricted-application-resources) | Downstream |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://owasp.org/Top10/A01_2021-Broken_Access_Control/](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |
| Public | 2 | [https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/) |
| Public | 3 | [https://cwe.mitre.org/data/definitions/306.html](https://cwe.mitre.org/data/definitions/306.html) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `3a73c153-abd7-40cd-86a5-4d57a42b9a44` |
| Schema | `objective::1.0` |
| Version | `3` |
| Created | `2026-05-04` |
| Modified | `2026-05-04` |
| TLP | clear (`TLP:CLEAR`) |
| Contributors | Hold Security Threat Research |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
