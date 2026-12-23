[Catalogue](../README.md) / [Threat vectors](README.md)

# Password hash cracking on Windows

*Threat vector · `threat::1.0` · version 2 · modified 2023-02-06 · TLP:CLEAR*

Threat actors often extract valid credentials from target systems. When
these credentials are in a hashed format, threat actors may use different
methods to crack and obtain the credentials in clear text. When this
information cannot be directly leveraged for higher privileges (like with
pass-the-hash, overpass-the-hash), it is required to crack it. Some methods
that threat actors use include: brute force, dictionary attack, or sub-set
of the dictionary attack named rainbow tables. Threat actors can use
a variety of tools to crack password hashes. For example,
Mimikatz, Hashcat, CrackStation, Password Cracker, Brutus Password Cracker,
Aircrack, THC Hydra, RainbowCrack, Cain and Abel, Medusa, John The Ripper,
ophCrack, WFuzz, L0phtCrack, OphCrack and others.

The threat actors can crack the password hashes, for example with JTR or
Hashcat cracking tools that use text files to match and crack the hashes. 
(an example for a text file could be: rockyou.txt)

gunzip /usr/share/wordlist/file.txt
john hash.txt /usr/share/wordlists/file.txt — format=nt

hashcat -m 1000 hash.txt /usr/share/wordlists/file.txt

An example of how to use Hashcat for a dictionary attack:

hashcat --attack-mode 0 --hash-type $number $hashes_file $wordlist_file

OR 

hashcat --loopback --attack-mode 0 --rules-file $rules_file --hash-type $number $hashes_file $wordlist_file

Example for Hashcat tool which can bruteforce any password from 4 to 8
characters long:

hashcat --attack-mode 3 --increment --increment-min 4 --increment-max 8 --hash-type $number $hashes_file "file"

Hashcat can also be started with custom charsets:

hashcat --attack-mode 3 --custom-charset1 "?u" --custom-charset2 "?l?u?d" --custom-charset3 "?d" --hash-type $number $hashes_file "file"

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Credential Access |
| Surface | Windows, Active Directory, Windows::Desktop, Remote Access, Microsoft::System Center, Web Servers, Database Management |
| Actors | [Enterprise] FIN6, FIN6, [Enterprise] Dragonfly, ENERGETIC BEAR |
| ATT&CK | [`T1110.002`](https://attack.mitre.org/techniques/T1110/002) Brute Force: Password Cracking |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** A threat actor is using already compromised Windows endpoint.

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
        kc7(["Defense Evasion<br>Pass the ticket using<br>Kerberos ticket"])
        kc8(["Command & Control"])
    end
    subgraph lane2["Network Propagation"]
        direction LR
        kc9(["Pivoting"])
        kc10(["Discovery<br>Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"])
        kc11(["Privilege Escalation"])
        kc12(["Execution<br>Abuse of Windows Utilities"])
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
    classDef related fill:#f5faff,stroke:#84caff,color:#194185
    class kc7,kc10,kc12 related
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* stadium = kill-chain phase; bold outline = this page. *Colours:* blue = this threat vector; light blue = a threat vector chained to it.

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
| Active Directory | Microsoft Active Directory on-premises directory services |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| Web Servers | HTTP servers and reverse proxies |
| Database Management | Database management systems |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] Dragonfly](https://attack.mitre.org/groups/G0035)<br>*also TEMP.Isotope, DYMALLOY, Berserk Bear, TG-4192 and 5 more* | `att&ck::G0035` | att&ck | [Dragonfly](https://attack.mitre.org/groups/G0035) is a cyber espionage group that has been attributed to Russia's Federal Security Service (FSB) Center 16. |
| ENERGETIC BEAR | `misp::64d6559c-6d5c-4585-bbf9-c17868f763ee` | misp | A Russian group that collects intelligence on the energy industry. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1110.002`](https://attack.mitre.org/techniques/T1110/002) | Brute Force: Password Cracking | Credential Access | *No rule* | Adversaries may use password cracking to attempt to recover usable credentials, such as plaintext passwords, when credential material such as password hashes are obtained. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Password hash cracking on Windows
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Defense Evasion"]
        thr3{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane2["Discovery"]
        thr4{{"Abusing Lolbins to<br>Enumerate Local and Domain<br>Accounts and Groups"}}
    end
    subgraph lane3["Execution"]
        thr5{{"Abuse of Windows Utilities"}}
    end
    subgraph lane4["Credential Access"]
        thr1{{"Password hash cracking on<br>Windows"}}
        thr2{{"Windows credential access<br>attempt"}}
    end
    thr2 -->|"precedes"| thr1
    thr2 -->|"precedes"| thr3
    thr2 -->|"precedes"| thr4
    thr2 -->|"precedes"| thr5
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://robertscocca.medium.com/cracking-windows-hashes-fb0af3108c0a](https://robertscocca.medium.com/cracking-windows-hashes-fb0af3108c0a) |
| Public | 2 | [https://securitygladiators.com/security/software/password-cracker/](https://securitygladiators.com/security/software/password-cracker/) |
| Public | 3 | [https://www.freecodecamp.org/news/crack-passwords-using-john-the-ripper-pentesting-tutorial/](https://www.freecodecamp.org/news/crack-passwords-using-john-the-ripper-pentesting-tutorial/) |
| Public | 4 | [https://medium.com/cyber-security-resources/hacking-and-cracking-ntlm-hash-to-get-windows-admin-password-f44819b01db5](https://medium.com/cyber-security-resources/hacking-and-cracking-ntlm-hash-to-get-windows-admin-password-f44819b01db5) |
| Public | 5 | [https://www.thehacker.recipes/ad/movement/credentials/cracking](https://www.thehacker.recipes/ad/movement/credentials/cracking) |
| Public | 6 | [https://www.softwaretestinghelp.com/password-cracker-tools/](https://www.softwaretestinghelp.com/password-cracker-tools/) |
| Public | 7 | [https://www.freecodecamp.org/news/hacking-with-hashcat-a-practical-guide/](https://www.freecodecamp.org/news/hacking-with-hashcat-a-practical-guide/) |
| Public | 8 | [https://crackstation.net/](https://crackstation.net/) |
| Public | 9 | [https://download.cnet.com/Password-Cracker/3000-2092_4-10226556.html](https://download.cnet.com/Password-Cracker/3000-2092_4-10226556.html) |
| Public | 10 | [https://www.darknet.org.uk/2006/09/brutus-password-cracker-download-brutus-aet2zip-aet2/](https://www.darknet.org.uk/2006/09/brutus-password-cracker-download-brutus-aet2zip-aet2/) |
| Public | 11 | [https://www.softpedia.com/get/Security/Encrypting/RainbowCrack.shtml](https://www.softpedia.com/get/Security/Encrypting/RainbowCrack.shtml) |
| Public | 12 | [https://sourceforge.net/projects/thc-hydra.mirror/](https://sourceforge.net/projects/thc-hydra.mirror/) |
| Public | 13 | [https://www.cyberpratibha.com/cain-and-abel-software-cracking-hashes/](https://www.cyberpratibha.com/cain-and-abel-software-cracking-hashes/) |
| Public | 14 | [https://l0phtcrack.gitlab.io/](https://l0phtcrack.gitlab.io/) |
| Public | 15 | [https://www.pwndefend.com/2021/10/18/password-auditing-with-l0phtcrack-7-a-quick-intro/](https://www.pwndefend.com/2021/10/18/password-auditing-with-l0phtcrack-7-a-quick-intro/) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `35c76d6c-2ac7-486e-b0b7-b56f6b110bec` |
| Schema | `threat::1.0` |
| Version | `2` |
| Created | `2023-02-03` |
| Modified | `2023-02-06` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
