[Catalogue](../README.md) / [Threat vectors](README.md)

# Pass the ticket using Kerberos ticket

*Threat vector · `threat::1.0` · version 2 · modified 2025-10-01 · TLP:CLEAR*

Pass-the-Ticket using Kerberos tickets is an advanced method wherein threat 
actors illicitly extract and exploit Kerberos tickets to gain unauthorized 
access within a network. In the Kerberos authentication process, a Ticket 
Granting Ticket (TGT) is issued to users upon login. Adversaries involves 
the extraction of these Kerberos tickets through various means, such as 
leveraging vulnerabilities, utilizing tools like Mimikatz, or exploiting 
system weaknesses.   

Subsequently, adversaries misuse the acquired tickets to authenticate
themselves on other network systems without the need for the user's
password, allowing lateral movement and potential access to sensitive
information. Commonly employed tools, like Mimikatz and Rubeus,
facilitate these malicious activities.  

There are several types of possible TGT (ticket granting ticket)
authentication methods, for example:   

1. Credential theft technique permitting lateral movement, escalating
privileges, and gaining access to sensitive resources (TGT)  

2. Silver Ticket: Compromising Service Accounts with Kerberos Silver
Tickets (forged TGS for specific Services); The Silver ticket attack
is based on crafting a valid TGS for a service once the NTLM hash
of a user account is owned. In this case, the NTLM hash of a computer
account (which is kind of a user account in AD) is owned. Hence, it is
possible to craft a ticket in order to get into that machine with
administrator privileges through the SMB service. (ref [3])  

3. Golden Ticket: (forged TGTs) 
The Golden ticket technique is similar to the Silver ticket one,
but in this case a TGT is crafted by using the NTLM hash of the krbtgt
AD account. The advantage of forging a TGT instead of TGS is being able
to access any service (or machine) in the domain. (ref [3])    

### Tools

To carry out these attacks, adversaries use various types of tools,
such as:    

#### Mimikatz  

Commands:  

sekurlsa::Minidump lsassdump.dmp
sekurlsa::logonPasswords

#### Rubeus  

Commands:  

\Rubeus.exe /ticket:base64blob
\Rubeus.exe ptt /ticket:BASE64BLOBHERE

#### Procdump  

Commands:  

procdump -ma lsass.exe lsass_dump  

The klist command that permit to see the Kerberos Tickets are the following:  

- Syntax: klist [-lh &lt;logonID.highpart>] [-li &lt;logonID.lowpart>] tickets | tgt | purge | sessions | kcd_cache | get | add_bind | query_bind | purge_bind
      * The syntax is related to Kerberos ticket management and credential cache management.

- Parameters:
    * -lh: Denotes the high part of the user's locally unique identifier (LUID), expressed in 
    hexadecimal. If neither -lh nor -li are present, the command defaults to the LUID of the 
    user who is currently signed in.
    * -li: Denotes the low part of the user's locally unique identifier (LUID), expressed in hexadecimal. 
    If neither -lh nor -li are present, the command defaults to the LUID of the user who is currently signed in.
    * tickets: Lists the currently cached ticket-granting-tickets (TGTs), and service tickets of the specified 
    logon session. This is the default option.
    * tgt: Displays the initial Kerberos TGT.
    * purge: Allows you to delete all the tickets of the specified logon session.
    * sessions: Displays a list of logon sessions on this computer.
    * kcd_cache: Displays the Kerberos constrained delegation cache information.
    * get: Allows you to request a ticket to the target computer specified by the service principal name (SPN).
    * add_bind: Allows you to specify a preferred domain controller for Kerberos authentication.
    * query_bind: Displays a list of cached preferred domain controllers for each domain that Kerberos has contacted.
    * purge_bind: Removes the cached preferred domain controllers for the domains specified.
    * kdcoptions: Displays the Key Distribution Center (KDC) options specified in RFC 4120.

| Property | Value |
| --- | --- |
| Criticality | High |
| Severity | Significant incident |
| Kill chain | Defense Evasion |
| Surface | Windows, Active Directory, OAuth / OIDC, Windows::Desktop, Remote Access |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] APT32, APT32, [Enterprise] BRONZE BUTLER, Tick |
| ATT&CK | [`T1550.003`](https://attack.mitre.org/techniques/T1550/003) Use Alternate Authentication Material: Pass the Ticket |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: High**. A High priority incident is likely to result in a demonstrable impact to public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Adversaries need to compromise an asset and be able to execute commands.

**Kill chain** (phase 7 of 18, stage Initial Foothold): … Exploitation → Persistence → **Defense Evasion** → Command & Control → Pivoting …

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
        kc5(["Exploitation<br>NTLM credentials dumping<br>via SMB connection"])
        kc6(["Persistence"])
        kc7(["Defense Evasion<br>this threat"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"])
        kc11(["Privilege Escalation<br>Pass the hash using<br>impersonation within an<br>existing process +1"])
        kc12(["Execution<br>Using a Windows command<br>prompt for credential<br>manipulation +3"])
        kc13(["Credential Access<br>Credential manipulation on<br>local Windows endpoint +4"])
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
    class kc7 focus
    classDef current fill:#eff8ff,stroke:#1570ef,color:#102a56,stroke-width:3px
    class kc7 current
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc5,kc10,kc11,kc12,kc13,kc14 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

| Dimension | Assessment | Description |
| --- | --- | --- |
| Severity | Significant incident | A cyber attack which has a serious impact on a large organisation or on wider / local government, or which poses a considerable risk to central government or (inter)national essential services. |
| Impact | Identity Theft<br>Business disruption<br>Data Breach | Acquisition of sufficient information and privileges to profess as a given individual, for the purpose of abusing and deceiving human trust relationships.<br>Business disruption<br>Non-public information has been accessed from the outside, and successfully extracted. |
| Leverage | Alter behavior<br>Elevation of privilege<br>Infrastructure Compromise | Influence or alter human behavior<br>Capacity to augment leverage over the target system by upgrading the compromised access rights<br>The compromised target is likely to be used to further expand the sphere of influence of the attacker and allow more potent vectors to be executed. |
| Viability | Likely | Probable (probably) - 55-80% |
| Kill chain | Defense Evasion | Techniques an attacker may specifically use for evading detection or avoiding other defenses. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| OAuth / OIDC | OAuth 2.0 and OpenID Connect authorisation/authentication protocols |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] BRONZE BUTLER](https://attack.mitre.org/groups/G0060)<br>*also REDBALDKNIGHT, Tick* | `att&ck::G0060` | att&ck | [BRONZE BUTLER](https://attack.mitre.org/groups/G0060) is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |
| Tick | `misp::add6554a-815a-4ac3-9b22-9337b9661ab8` | misp | Tick is a cyber espionage group with likely Chinese origins that has been active since at least 2008. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1550.003`](https://attack.mitre.org/techniques/T1550/003) | Use Alternate Authentication Material: Pass the Ticket | Lateral Movement | *No rule* | Adversaries may “pass the ticket” using stolen Kerberos tickets to move laterally within an environment, bypassing normal system access controls. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Pass the ticket using Kerberos ticket
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr15{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr1{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Discovery"]
        thr13{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    subgraph lane4["Privilege Escalation"]
        thr4{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr5{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane5["Execution"]
        thr7{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr8{{"PowerShell usage for<br>credential manipulation"}}
        thr9{{"Script execution on<br>Windows for credential<br>manipulation"}}
        thr14{{"Abuse of Windows Utilities"}}
    end
    subgraph lane6["Credential Access"]
        thr2{{"Credential manipulation on<br>local Windows endpoint"}}
        thr6{{"Mimikatz execution on<br>compromised endpoint"}}
        thr10{{"Manipulation of<br>credentials stored in<br>LSASS"}}
        thr11{{"Windows credential access<br>attempt"}}
        thr12{{"Password hash cracking on<br>Windows"}}
    end
    subgraph lane7["Lateral Movement"]
        thr3{{"Pass-the-hash on SMB<br>network shares"}}
    end
    thr1 -->|"precedes"| thr2
    thr3 -->|"precedes"| thr2
    thr4 -->|"precedes"| thr2
    thr5 -->|"precedes"| thr2
    thr6 ==>|"implemented"| thr2
    thr7 ==>|"implemented"| thr2
    thr8 ==>|"implemented"| thr2
    thr9 ==>|"implemented"| thr2
    thr2 -->|"precedes"| thr10
    thr11 -->|"precedes"| thr1
    thr11 -->|"precedes"| thr12
    thr11 -->|"precedes"| thr13
    thr11 -->|"precedes"| thr14
    thr15 -->|"precedes"| thr3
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
| Public | 1 | [https://adsecurity.org/?p=556](https://adsecurity.org/?p=556) |
| Public | 2 | [https://www.netwrix.com/pass_the_ticket.html](https://www.netwrix.com/pass_the_ticket.html) |
| Public | 3 | [https://www.tarlogic.com/blog/how-to-attack-kerberos/](https://www.tarlogic.com/blog/how-to-attack-kerberos/) |
| Public | 4 | [https://dmcxblue.gitbook.io/red-team-notes-2-0/red-team-techniques/defense-evasion/t1550-use-alternate-authentication-material/pass-the-ticket](https://dmcxblue.gitbook.io/red-team-notes-2-0/red-team-techniques/defense-evasion/t1550-use-alternate-authentication-material/pass-the-ticket) |
| Public | 5 | [https://www.netwrix.com/silver_ticket_attack_forged_service_tickets.html](https://www.netwrix.com/silver_ticket_attack_forged_service_tickets.html) |
| Public | 6 | [https://adsecurity.org/?p=2011](https://adsecurity.org/?p=2011) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `03cc9593-e7cf-484b-ae9c-684bf6f7199f` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2022-09-23` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
