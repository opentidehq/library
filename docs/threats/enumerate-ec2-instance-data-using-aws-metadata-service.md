[Catalogue](../README.md) / [Threat vectors](README.md)

# Enumerate EC2 instance data using AWS metadata service

*Threat vector · `threat::1.0` · version 6 · modified 2023-01-05 · TLP:CLEAR*

Threat actors collect AWS IDs from EC instances by using AWS metadata
service that is running by default. AWS account ID is a unique identifier
that is used to identify an AWS account, AWS resource management or to
access to AWS services.

Threat actors can extract different elements from metadata service, for
example: 

- accountId
- architecture
- availabilityZone
- billingProducts
- devpayProductCodes
- marketplaceProductCodes
- imageId
- instanceId
- instanceType
- kernelId
- pendingTime
- privateIp
- ramdiskId
- region
- version

AWS metadata keeps information for the instance such as instance id,
AMI id, hostname, ip address, security groups, public-ip and others.
Instance metadata usually is divided into different categories. Instance
metadata build based on the category is specified with a new version
number. In some cases the instance metadata is available only when a new
build version is launched. The categories are classified for example by
elastic-gpu-id, role-name, instance-type, operation system (windows, mac or
linux), ami-id (Amazon Machine Image ID), public-ip, vhostmd and by the
version when category was released.

Examples: 

Category:                                        Version ID:
ami-id                                           1.0
block-device-mapping/ami                         2007-12-15
elastic-gpus/associations/elastic-gpu-id         2016-11-30
iam/security-credentials/role-name               2012-01-12
network/interfaces/macs/mac/public-hostname      2011-01-01

Threat actors can extract information from the AWS metadata service with
the user token and curl command. For curl commands - cURL tool is usually
used for automation of AWS metadata information collection. 

Tools like curl on *nix-based systems, or Invoke-Rest Method in PowerShell
on Windows are used for extraction of AWS metadata as they send GET requests
for data collection. AWS exposes an Instance Metadata endpoint on every EC2 
Instance at the address: http://169.254.169.254

Example: 

curl http://169.254.169.254/latest/meta-data/

OR

Curl command with a token for extraction of additional matadata information: 

TOKEN=`curl -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600"`
curl -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/dynamic/instance-identity/document

Example for extraction of AWS metadata with bash script:

INSTANCEID=$(curl -sL http://169.254.169.254/latest/meta-data/instance-id)
$ echo INSTANCEID

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Collection |
| Surface | AWS, AWS::Compute::EC2, Web Servers, Remote Access, Windows::Server |
| ATT&CK | [`T1119`](https://attack.mitre.org/techniques/T1119) Automated Collection<br>[`T1552.005`](https://attack.mitre.org/techniques/T1552/005) Unsecured Credentials: Cloud Instance Metadata API |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** In AWS, the metadata service can by design be queried from a running
instance. A threat actor needs to control an EC2 instance or a
vulnerability in a running application that enables querying the instance
meta data service remotely, such as a SSRF vulnerability.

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
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Nuisance | Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Information Disclosure | Threat action intending to read a file that one was not granted access to, or to read data in transit. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Collection | Techniques used to identify and gather data from a target network prior to exfiltration. |

## Surface

| Surface | Description |
| --- | --- |
| AWS | Amazon Web Services cloud platform |
| AWS::Compute::EC2 | Amazon Elastic Compute Cloud (virtual servers) |
| Web Servers | HTTP servers and reverse proxies |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Server | Microsoft Windows Server editions |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1552.005`](https://attack.mitre.org/techniques/T1552/005) | Unsecured Credentials: Cloud Instance Metadata API | Credential Access | *No rule* | Adversaries may attempt to access the Cloud Instance Metadata API to collect credentials and other sensitive data. |
| [`T1119`](https://attack.mitre.org/techniques/T1119) | Automated Collection | Collection | *No rule* | Once established within a system or network, an adversary may use automated techniques for collecting internal data. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://hackingthe.cloud/aws/enumeration/account_id_from_ec2/](https://hackingthe.cloud/aws/enumeration/account_id_from_ec2/) |
| Public | 2 | [https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html) |
| Public | 3 | [https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) |
| Public | 4 | [https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-categories.html](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-categories.html) |
| Public | 5 | [https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html) |
| Public | 6 | [https://medium.com/@radhagayathripatel/retrieving-aws-ec2-instance-metadata-using-metadata-in-scripts-251bf18dbabf](https://medium.com/@radhagayathripatel/retrieving-aws-ec2-instance-metadata-using-metadata-in-scripts-251bf18dbabf) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `e7f05c4e-ca96-45e5-9788-116f802e1f32` |
| Schema | `threat::1.0` |
| Version | `6` |
| Created | `2022-11-30` |
| Modified | `2023-01-05` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
