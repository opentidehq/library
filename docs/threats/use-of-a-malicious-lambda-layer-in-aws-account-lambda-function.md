[Catalogue](../README.md) / [Threat vectors](README.md)

# Use of a malicious lambda layer in AWS account lambda function

*Threat vector · `threat::1.0` · version 1 · modified 2022-11-23 · TLP:CLEAR*

A Lambda layer is an archive containing additional code, such as libraries,
dependencies, or even custom runtimes that is are extract to the /opt directory in the execution environment of the function they are added to. While AWS provides a few layers, developers
may also create custom ones to share in their organization, or use an external one
by pointing to a particular ARN. Layers are immutable, meaning once they are
created, a version is made and further changes would bump the version.
A threat actor can compromise one or more lambda functions by centrally 
compromising a lambda layer used by one or more other AWS accounts. This 
can also be a third party lambda layer in use by EC accounts. 

Once a new version of a lambda layer exists, it can  get deployed 
via some trigger+action needed on the side of the lambda administrator, 
unless the threat actor controls credentials to deploy or update lambda 
functions.

| Property | Value |
| --- | --- |
| Criticality | Low |
| Severity | Localised incident |
| Kill chain | Execution |
| Surface | AWS::Compute::Lambda, Serverless |
| ATT&CK | [`T1648`](https://attack.mitre.org/techniques/T1648) Serverless Execution<br>[`T1195.001`](https://attack.mitre.org/techniques/T1195/001) Supply Chain Compromise: Compromise Software Dependencies and Development Tools |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Low**. A Low priority incident is unlikely to affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires that a threat actor can deploy code changes to a third party
or an EC controlled/deployed lambda layer in use by EC account(s), or 
that a threat actor can add a malicious lambda layer to a new or existing
lambda function.

**Kill chain** (phase 12 of 18, stage Network Propagation): … Discovery → Privilege Escalation → **Execution** → Credential Access → Lateral Movement …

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
        kc7(["Defense Evasion"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>this threat"])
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
    class kc12 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc12 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Data Breach<br>IP Loss<br>Legal and regulatory<br>Nuisance<br>Operating costs | Non-public information has been accessed from the outside, and successfully extracted.<br>Particular, key data, information and blueprint conducive to the organization capability to gain and retain a commercial or geopolitical advantage has been accessed, and their content potentially used by competitors or other adversaries.<br>Legal and regulatory costs<br>Small and mostly inconsequential to day to day operations, but noticed.<br>Increased operating costs |
| Leverage | Alter behavior<br>Dwelling<br>Information Disclosure<br>Infrastructure Compromise<br>Modify configuration<br>Modify data<br>Tampering | Influence or alter human behavior<br>Active or passive extended presence in the target, which performs adversarial operations continuously.<br>Threat action intending to read a file that one was not granted access to, or to read data in transit.<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed.<br>Modify configuration or services<br>Modify stored data or content<br>Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| AWS::Compute::Lambda | AWS Lambda serverless compute |
| Serverless | Cloud-agnostic serverless compute (when not provider-specific) |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1195.001`](https://attack.mitre.org/techniques/T1195/001) | Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Initial Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may manipulate software dependencies and development tools prior to receipt by a final consumer for the purpose of data or system compromise. |
| [`T1648`](https://attack.mitre.org/techniques/T1648) | Serverless Execution | Execution | *No rule* | Adversaries may abuse serverless computing, integration, and automation services to execute arbitrary code in cloud environments. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://levelup.gitconnected.com/cloud-security-table-top-exercises-629d353c268e](https://levelup.gitconnected.com/cloud-security-table-top-exercises-629d353c268e) |
| Public | 2 | [https://docs.aws.amazon.com/lambda/latest/dg/configuration-layers.html](https://docs.aws.amazon.com/lambda/latest/dg/configuration-layers.html) |
| Public | 3 | [https://docs.aws.amazon.com/lambda/latest/dg/invocation-layers.html](https://docs.aws.amazon.com/lambda/latest/dg/invocation-layers.html) |
| Public | 4 | [https://docs.aws.amazon.com/lambda/latest/dg/lambda-monitoring.html](https://docs.aws.amazon.com/lambda/latest/dg/lambda-monitoring.html) |
| Public | 5 | [https://github.com/aws-amplify/amplify-cli/issues/6100](https://github.com/aws-amplify/amplify-cli/issues/6100) |
| Public | 6 | [https://lukemiller.dev/blog/jest-test-with-lambda-layers-mocking-a-ote-layer/](https://lukemiller.dev/blog/jest-test-with-lambda-layers-mocking-a-ote-layer/) |
| Public | 7 | [https://medium.com/devops-techable/how-to-work-with-lambda-layers-352ddb32f345](https://medium.com/devops-techable/how-to-work-with-lambda-layers-352ddb32f345) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `2d3b113e-c6ad-492f-a6cb-1590a8d1191d` |
| Schema | `threat::1.0` |
| Version | `1` |
| Created | `2022-11-22` |
| Modified | `2022-11-23` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
