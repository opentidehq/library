[Catalogue](../README.md) / [Threat vectors](README.md)

# Using a Windows command prompt for credential manipulation

*Threat vector · `threat::1.0` · version 3 · modified 2023-01-26 · TLP:CLEAR*

Threat actors may use Windows commad prompt commands to search for, access
in order to manipulate (create, modify, delete, read) user's credentials
locally or in a domain. For example, they can extract user's passwords from
Credential Manager. Windows Credential Manager is a store with all user's
saved passwords automatically during user daily work. It provides an
interface from where the credentials can be managed. To access Credential
Manager, the threat actor needs to elevate his previleges to administrator
and run the command promt console with "Run as administrator".

Cmdkey.exe is a command-prompt utility which can create, list, and delete
stored user names and passwords or credentials. It's usually located in the 
%SYSTEM% sub-folder and its usual size is around 13,850 bytes.

Example for try to gain user's details with cmdkey from Windows Credential
Manager:

cmdkey /list:testTarget

The command returns the Target(testTarget), Type(Domain Password), and the
Username(testUser).

A threat actor can also manipulate the Credential Manager database, for
example to add, modify or delete credentials from manager sections. It is
possible to add an Internet or network address, user name, password and
others.

Example for adding of entry in Credential Manager. With the command below
a threat actor can add username-password key pair for access to specific
system.

cmdkey /add:computer-name /user:user-name /pass:your-password

Example for deletion of entry in Credential Manager. A threat actor fist
execute list command to see all potential targets and select an entry for
deletion.

cmdkey /list
cmdkey /delete:target-name

Another approach to search and retrieve user's credentials with command
promt is for example with net utility. Net utility executed via the network 
is used to query for user's password. The passwords can be storred on shared
network drives or locally.

Example:

net use \\unc\path /user:username password

or 

net use \\%userdnsdomain% /user:%userdomain%\%username% *

The asterisk at the end forces to ask for password.

With net utility a threat actor can also modify already existing user name
or password or to delete the existing credentials entry. 

Examples: 

net user &lt;username> *
&lt;type a new password>
&lt;retype the new password to confirm>

The command below will set the password to blank:
net user username "" 

The following command will remove the password for the user with the
specified userneme:

net user &lt;username> /passwordreq:no

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Localised incident |
| Kill chain | Execution |
| Surface | Windows, Application Layer::HTTP, Remote Access, Windows::Desktop, Web Servers |
| Actors | [Enterprise] Deep Panda, APT19, [Enterprise] APT32, APT32, [Enterprise] APT39, APT39, [Enterprise] Dragonfly, ENERGETIC BEAR, [Enterprise] FIN6, FIN6, [Enterprise] FIN7, FIN7, [Enterprise] Fox Kitten, Fox Kitten, [Enterprise] OilRig, OilRig, [Enterprise] APT29, UNC2452 |
| ATT&CK | [`T1059.003`](https://attack.mitre.org/techniques/T1059/003) Command and Scripting Interpreter: Windows Command Shell<br>[`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires an already compromised Windows endpoint and in some cases elevated
administrator privileges to command prompt interface.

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
        kc5(["Exploitation<br>GoGra backdoor +1"])
        kc6(["Persistence<br>Abuse Windows Utilities to<br>Enable Persistence"])
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery"])
        kc11(["Privilege Escalation<br>Pass the hash using<br>impersonation within an<br>existing process +1"])
        kc12(["Execution<br>this threat"])
        kc13(["Credential Access<br>Credential manipulation on<br>local Windows endpoint +2"])
        kc14(["Lateral Movement<br>Pass-the-hash on SMB<br>network shares"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5,kc6,kc7,kc11,kc13,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Localised incident | A cyber attack on an individual, or preliminary indications of cyber activity against a small or medium-sized organisation. |
| Impact | Nuisance | Small and mostly inconsequential to day to day operations, but noticed. |
| Leverage | Tampering | Threat action intending to maliciously change or modify persistent data, such as records in a database, and the alteration of data in transit between two computers over an open network, such as the Internet. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Remote Access | Remote access solutions (non-VPN) |
| Windows::Desktop | Microsoft Windows desktop editions |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] Deep Panda](https://attack.mitre.org/groups/G0009)<br>*also Shell Crew, WebMasters, KungFu Kittens, PinkPanther and 1 more* | `att&ck::G0009` | att&ck | [Deep Panda](https://attack.mitre.org/groups/G0009) is a suspected Chinese threat group known to target many industries, including government, defense, financial, and telecommunications. |
| APT19 | `misp::066d25c1-71bd-4bd4-8ca7-edbba00063f4` | misp | Adversary group targeting financial, technology, non-profit organisations. |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] APT39](https://attack.mitre.org/groups/G0087)<br>*also ITG07, Chafer, Remix Kitten* | `att&ck::G0087` | att&ck | [APT39](https://attack.mitre.org/groups/G0087) is one of several names for cyber espionage activity conducted by the Iranian Ministry of Intelligence and Security (MOIS) through the front company Rana Intelligence Computing since at least… |
| APT39 | `misp::c2c64bd3-a325-446f-91a8-b4c0f173a30b` | misp | APT39 was created to bring together previous activities and methods used by this actor, and its activities largely align with a group publicly referred to as "Chafer." However, there are differences in what has been publicly reported due… |
| [[Enterprise] Dragonfly](https://attack.mitre.org/groups/G0035)<br>*also TEMP.Isotope, DYMALLOY, Berserk Bear, TG-4192 and 5 more* | `att&ck::G0035` | att&ck | [Dragonfly](https://attack.mitre.org/groups/G0035) is a cyber espionage group that has been attributed to Russia's Federal Security Service (FSB) Center 16. |
| ENERGETIC BEAR | `misp::64d6559c-6d5c-4585-bbf9-c17868f763ee` | misp | A Russian group that collects intelligence on the energy industry. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] Fox Kitten](https://attack.mitre.org/groups/G0117)<br>*also UNC757, Parisite, Pioneer Kitten, RUBIDIUM and 1 more* | `att&ck::G0117` | att&ck | [Fox Kitten](https://attack.mitre.org/groups/G0117) is threat actor with a suspected nexus to the Iranian government that has been active since at least 2017 against entities in the Middle East, North Africa, Europe, Australia, and North… |
| Fox Kitten | `misp::bfb0bc20-5bdf-47ff-b07f-dbd9a3cb9772` | misp | PIONEER KITTEN is an Iran-based adversary that has been active since at least 2017 and has a suspected nexus to the Iranian government. |
| [[Enterprise] OilRig](https://attack.mitre.org/groups/G0049)<br>*also COBALT GYPSY, IRN2, APT34, Helix Kitten and 7 more* | `att&ck::G0049` | att&ck | [OilRig](https://attack.mitre.org/groups/G0049) is a suspected Iranian threat group that has targeted Middle Eastern and international victims since at least 2014. |
| OilRig | `misp::42be2a84-5a5c-4c6d-9864-3f09d75bb0ba` | misp | OilRig is an Iranian threat group operating primarily in the Middle East by targeting organizations in this region that are in a variety of different industries; however, this group has occasionally targeted organizations outside of the… |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059.003`](https://attack.mitre.org/techniques/T1059/003) | Command and Scripting Interpreter: Windows Command Shell | Execution | *No rule* | Adversaries may abuse the Windows command shell for execution. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Using a Windows command prompt for credential manipulation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr11{{"GoGra backdoor"}}
        thr15{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Persistence"]
        thr13{{"Abuse Windows Utilities to<br>Enable Persistence"}}
    end
    subgraph lane3["Defense Evasion"]
        thr7{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane4["Privilege Escalation"]
        thr8{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr9{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane5["Execution"]
        thr1{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr4{{"PowerShell usage for<br>credential manipulation"}}
        thr5{{"Script execution on<br>Windows for credential<br>manipulation"}}
        thr12{{"Use Windows utilities to<br>manipulate a local account<br>or group"}}
        thr14{{"Abuse of Windows Utilities"}}
    end
    subgraph lane6["Credential Access"]
        thr2{{"Credential manipulation on<br>local Windows endpoint"}}
        thr3{{"Mimikatz execution on<br>compromised endpoint"}}
        thr10{{"Manipulation of<br>credentials stored in<br>LSASS"}}
    end
    subgraph lane7["Lateral Movement"]
        thr6{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr1 ==>|"implemented"| thr2
    thr3 ==>|"implemented"| thr2
    thr4 ==>|"implemented"| thr2
    thr5 ==>|"implemented"| thr2
    thr6 -->|"precedes"| thr2
    thr7 -->|"precedes"| thr2
    thr8 -->|"precedes"| thr2
    thr9 -->|"precedes"| thr2
    thr2 -->|"precedes"| thr10
    thr11 -->|"precedes"| thr1
    thr12 -->|"precedes"| thr1
    thr12 -->|"precedes"| thr4
    thr12 -->|"precedes"| thr13
    thr14 ==>|"implemented"| thr12
    thr15 -->|"precedes"| thr6
    thr14 ==>|"implemented"| thr13
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11,thr12,thr13,thr14,thr15 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane7 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmdkey](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmdkey) |
| Public | 2 | [https://social.technet.microsoft.com/wiki/contents/articles/1410.windows-how-to-run-with-alternate-credentials-and-open-elevated-command-prompts.aspx](https://social.technet.microsoft.com/wiki/contents/articles/1410.windows-how-to-run-with-alternate-credentials-and-open-elevated-command-prompts.aspx) |
| Public | 3 | [https://stackoverflow.com/questions/28470945/retrieving-password-from-windows-credential-manager-using-cmd](https://stackoverflow.com/questions/28470945/retrieving-password-from-windows-credential-manager-using-cmd) |
| Public | 4 | [https://www.thewindowsclub.com/manage-credential-manager-using-command-prompt](https://www.thewindowsclub.com/manage-credential-manager-using-command-prompt) |
| Public | 5 | [https://serverfault.com/questions/410240/is-there-a-windows-command-line-utility-to-verify-user-credentials](https://serverfault.com/questions/410240/is-there-a-windows-command-line-utility-to-verify-user-credentials) |
| Public | 6 | [https://www.technig.com/managing-user-account-using-command-line/](https://www.technig.com/managing-user-account-using-command-line/) |
| Public | 7 | [https://superuser.com/questions/122764/ove-a-users-password-using-net-command](https://superuser.com/questions/122764/ove-a-users-password-using-net-command) |
| Public | 8 | [https://www.mandiant.com/resources/blog/pick-six-intercepting-a-fin6-intrusion](https://www.mandiant.com/resources/blog/pick-six-intercepting-a-fin6-intrusion) |
| Public | 9 | [https://www.fbi.gov/contact-us/field-offices/seattle/news/stories/how-cyber-crime-group-fin7-attacked-and-stole-data-from-hundreds-of-us-companies](https://www.fbi.gov/contact-us/field-offices/seattle/news/stories/how-cyber-crime-group-fin7-attacked-and-stole-data-from-hundreds-of-us-companies) |
| Public | 10 | [https://securityaffairs.com/97957/apt/fox-kitten-campaign-vpn-bugs.html](https://securityaffairs.com/97957/apt/fox-kitten-campaign-vpn-bugs.html) |
| Public | 11 | [https://threatpost.com/ke3chang-apt-undocumented-backdoor/146537/](https://threatpost.com/ke3chang-apt-undocumented-backdoor/146537/) |
| Public | 12 | [https://www.wired.com/2017/05/close-look-notorious-apt32-hacking-group-action/](https://www.wired.com/2017/05/close-look-notorious-apt32-hacking-group-action/) |
| Public | 13 | [https://www2.fireeye.com/rs/848-DID-242/images/rpt_APT37.pdf](https://www2.fireeye.com/rs/848-DID-242/images/rpt_APT37.pdf) |
| Public | 14 | [https://www.bleepingcomputer.com/news/security/russian-apt29-hackers-stealthy-malware-undetected-for-years/](https://www.bleepingcomputer.com/news/security/russian-apt29-hackers-stealthy-malware-undetected-for-years/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `06523ed4-7881-4466-9ac5-f8417e972d13` |
| Schema | `threat::1.0` |
| Version | `3` |
| Created | `2023-01-26` |
| Modified | `2023-01-26` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
