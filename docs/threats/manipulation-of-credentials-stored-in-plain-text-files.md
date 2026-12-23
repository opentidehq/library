[Catalogue](../README.md) / [Threat vectors](README.md)

# Manipulation of credentials stored in plain text files

*Threat vector · `threat::1.0` · version 3 · modified 2023-02-03 · TLP:CLEAR*

Threat actors are searching for credentials stored in plain text, usually in
an application's properties, configuration files, system memory or other
places in the system. Storing a plain text password could lead to data
leakage because, for example when the passwords are stored in clear text
in a configuration file everyone who has read access to the file can see
and steal the passwords. In most cases, even storage of a plaintext
password in a memory is considered as a security risk if the password
is not cleared immediately after it is used. Good password management
policies require that a password shouldn't be stored in a plaintext.

In some cases the user's passwords are stored in plain text when a program
application or system file crates and saves them automatically in a file
without encryption. In other cases the credentials can be stored in clear 
text by user's mistake. Threat actors are using different methods like:
password cracking, dictionary attack, social engineering and phishing
attacks, man in the middle attack, malware injections and others to steal
and manipulate credentials stored in a plain text.

One example of manipulation of credentials stored in plain text files is by
using a technique called "password cracking." This involves using a computer
program to repeatedly guess a password or its hash until the correct one is
found. If the plain text file containing the credentials is not properly
secured, an attacker could gain access to sensitive information such as
username and password combinations. Threat actors are using variety of
different tools to crack user's credentials, for example: John the Ripper,
Hashcat, Aircrack-ng, Cain and Abel, Mimikatz, custom python scripts and
others. 

Example for a code that reads a password from a properties file and uses
the password to connect to a database:

Properties prop = new Properties();
prop.load(new FileInputStream("config.properties"));
String password = prop.getProperty("password");

DriverManager.getConnection(url, usr, password);

Example for a python script scanning for files stored in a clear text:

# put your path here 
# Network SMB path you want to search 
root_dir = ("xxxxxx", "etc.")
# location where you want to put the result 
stored_dir = 'xxxxxxxxx'
# exception you want to filter
exception_path = ["snapshot"]

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Windows::Desktop, Remote Access, Microsoft::System Center, Development, Database Management, Web Servers |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] APT37, APT37, [Enterprise] FIN6, FIN6, [Enterprise] LAPSUS$, LAPSUS, [Enterprise] FIN7, FIN7, [Enterprise] Wizard Spider, UNC1878 |
| ATT&CK | [`T1552`](https://attack.mitre.org/techniques/T1552) Unsecured Credentials<br>[`T1565`](https://attack.mitre.org/techniques/T1565) Data Manipulation<br>[`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping<br>[`T1555.003`](https://attack.mitre.org/techniques/T1555/003) Credentials from Password Stores: Credentials from Web Browsers<br>[`T1110.002`](https://attack.mitre.org/techniques/T1110/002) Brute Force: Password Cracking<br>[`T1003.007`](https://attack.mitre.org/techniques/T1003/007) OS Credential Dumping: Proc Filesystem |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor is using an already compromised Windows endpoint.

**Kill chain** (phase 13 of 18, stage Network Propagation): … Privilege Escalation → Execution → **Credential Access** → Lateral Movement → Collection …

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
        kc13(["Credential Access<br>this threat"])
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
    class kc13 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc13 current
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Moderate incident | A cyber attack on a small organisation, or which poses a considerable risk to a medium-sized organisation, or preliminary indications of cyber activity against a large organisation or the government. |
| Impact | Nuisance | Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Tampering | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Credential Access | Techniques resulting in the access of, or control over, system, service or domain credentials. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| Development | Software development tools and platforms |
| Database Management | Database management systems |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] APT37](https://attack.mitre.org/groups/G0067)<br>*also InkySquid, ScarCruft, Reaper, Group123 and 2 more* | `att&ck::G0067` | att&ck | [APT37](https://attack.mitre.org/groups/G0067) is a North Korean state-sponsored cyber espionage group that has been active since at least 2012. |
| APT37 | `misp::50cd027f-df14-40b2-aa22-bf5de5061163` | misp | APT37 has likely been active since at least 2012 and focuses on targeting the public and private sectors primarily in South Korea. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] LAPSUS$](https://attack.mitre.org/groups/G1004)<br>*also DEV-0537, Strawberry Tempest* | `att&ck::G1004` | att&ck | [LAPSUS$](https://attack.mitre.org/groups/G1004) is cyber criminal threat group that has been active since at least mid-2021. |
| LAPSUS | `misp::d9e5be22-1a04-4956-af6c-37af02330980` | misp | An actor group conducting large-scale social engineering and extortion campaign against multiple organizations with some seeing evidence of destructive elements. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |
| [`T1003.007`](https://attack.mitre.org/techniques/T1003/007) | OS Credential Dumping: Proc Filesystem | Credential Access | *No rule* | Adversaries may gather credentials from the proc filesystem or `/proc`. |
| [`T1110.002`](https://attack.mitre.org/techniques/T1110/002) | Brute Force: Password Cracking | Credential Access | *No rule* | Adversaries may use password cracking to attempt to recover usable credentials, such as plaintext passwords, when credential material such as password hashes are obtained. |
| [`T1552`](https://attack.mitre.org/techniques/T1552) | Unsecured Credentials | Credential Access | [Shai-Hulud Anomalous npm Package Publish from Non-Baseline Identity](../rules/shai-hulud-anomalous-npm-package-publish-from-non-baseline-identity.md)<br>[Shai-Hulud Bulk Credential-Candidate File Access on Developer Hosts](../rules/shai-hulud-bulk-credential-candidate-file-access-on-developer-hosts.md)<br>[Shai-Hulud Developer Secret-File Access Followed by Outbound Egress](../rules/shai-hulud-developer-secret-file-access-followed-by-outbound-egress.md)<br>[Shai-Hulud Known On-Disk and Network Indicator Match](../rules/shai-hulud-known-on-disk-and-network-indicator-match.md)<br>[Shai-Hulud Large Encoded Payload in Outbound HTTP from Developer or Build Hosts](../rules/shai-hulud-large-encoded-payload-in-outbound-http-from-developer-or-build-hosts.md)<br>[Shai-Hulud Package Manager Install Spawning Suspicious Child Processes](../rules/shai-hulud-package-manager-install-spawning-suspicious-child-processes.md)<br>[Shai-Hulud Unexpected GitHub Repository or Workflow Creation](../rules/shai-hulud-unexpected-github-repository-or-workflow-creation.md) | Adversaries may search compromised systems to find and obtain insecurely stored credentials. |
| [`T1555.003`](https://attack.mitre.org/techniques/T1555/003) | Credentials from Password Stores: Credentials from Web Browsers | Credential Access | *No rule* | Adversaries may acquire credentials from web browsers by reading files specific to the target browser. |
| [`T1565`](https://attack.mitre.org/techniques/T1565) | Data Manipulation | Impact | *No rule* | Adversaries may insert, delete, or manipulate data in order to influence external outcomes or hide activity, thus threatening the integrity of the data. |

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://owasp.org/www-community/vulnerabilities/Password_Plaintext_Storage](https://owasp.org/www-community/vulnerabilities/Password_Plaintext_Storage) |
| Public | 2 | [https://www.digitalcitizen.life/which-windows-passwords-credentials-can-be-easily-cracked/](https://www.digitalcitizen.life/which-windows-passwords-credentials-can-be-easily-cracked/) |
| Public | 3 | [https://www.passcamp.com/blog/dangers-of-storing-and-sharing-passwords-in-plaintext/](https://www.passcamp.com/blog/dangers-of-storing-and-sharing-passwords-in-plaintext/) |
| Public | 4 | [https://dingtoffee.medium.com/clear-text-password-scanner-58fef77e4b2d](https://dingtoffee.medium.com/clear-text-password-scanner-58fef77e4b2d) |
| Public | 5 | [https://cwe.mitre.org/data/definitions/256.html](https://cwe.mitre.org/data/definitions/256.html) |
| Public | 6 | [https://cwe.mitre.org/data/definitions/312.html](https://cwe.mitre.org/data/definitions/312.html) |
| Public | 7 | [https://woshub.com/how-to-get-plain-text-passwords-of-windows-users/#h2_4](https://woshub.com/how-to-get-plain-text-passwords-of-windows-users/#h2_4) |
| Public | 8 | [https://thehackernews.com/2022/11/apt29-exploited-windows-feature-to.html](https://thehackernews.com/2022/11/apt29-exploited-windows-feature-to.html) |
| Public | 9 | [https://malpedia.caad.fkie.fraunhofer.de/actor/apt37](https://malpedia.caad.fkie.fraunhofer.de/actor/apt37) |
| Public | 10 | [https://know.netenrich.com/blog/fin6-know-your-threat-actor/](https://know.netenrich.com/blog/fin6-know-your-threat-actor/) |
| Public | 11 | [https://techcrunch.com/2022/03/23/microsoft-lapsus-hack-source-code/?guccounter=1&guce_referrer=aHR0cHM6Ly93d3cuYmluZy5jb20v&guce_referrer_sig=AQAAACu6oXda6fU_vTO_ITnANFi1ZPISubNID3kQVVIIRBVs66RYTxjTth2PCAn5DQkoUmnlR2cSzjKPPbVrUcJN1BWJpXhKL_I0Go8-xQeeROvzIhzNuEdbll2m7OY9PHeCnsjkIZJkUOrceGKkt6IAzdTE4MNMWs83kzZwWQa2UcdD](https://techcrunch.com/2022/03/23/microsoft-lapsus-hack-source-code/?guccounter=1&guce_referrer=aHR0cHM6Ly93d3cuYmluZy5jb20v&guce_referrer_sig=AQAAACu6oXda6fU_vTO_ITnANFi1ZPISubNID3kQVVIIRBVs66RYTxjTth2PCAn5DQkoUmnlR2cSzjKPPbVrUcJN1BWJpXhKL_I0Go8-xQeeROvzIhzNuEdbll2m7OY9PHeCnsjkIZJkUOrceGKkt6IAzdTE4MNMWs83kzZwWQa2UcdD) |
| Public | 12 | [https://www.fbi.gov/contact-us/field-offices/seattle/news/stories/how-cyber-crime-group-fin7-attacked-and-stole-data-from-hundreds-of-us-companies](https://www.fbi.gov/contact-us/field-offices/seattle/news/stories/how-cyber-crime-group-fin7-attacked-and-stole-data-from-hundreds-of-us-companies) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `82dce94c-7b18-4cb9-bae0-56716b580418` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2023-01-30` |
| Modified | `2023-02-03` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
