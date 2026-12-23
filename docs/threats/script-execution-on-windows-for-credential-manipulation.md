[Catalogue](../README.md) / [Threat vectors](README.md)

# Script execution on Windows for credential manipulation

*Threat vector · `threat::1.0` · version 5 · modified 2025-10-01 · TLP:CLEAR*

One example of script execution for credential manipulation is the use of a
Python or other type of script to access and read/change a user's credentials
stored in a file, such as Windows Credential Manager. 
The script could be designed to read the file, decrypt the stored
credentials, make changes to the username or password, and then save the
updated information back to the file. Threat actors are using also different
cmd utilities in combination with script commands to gain or modify user's
credentials. For example, such utilities can be cmdkey, keyring libraries
and others.

Example for a script that can manipulate a credentials file:

import os
import json
import base64

# Function to encrypt the credentials
def encrypt_credentials(credentials):
encoded_credentials = base64.b64encode(json.dumps(credentials).encode())
return encoded_credentials.decode()

# Function to decrypt the credentials
def decrypt_credentials(encoded_credentials):
decoded_credentials = json.loads(base64.b64decode(encoded_credentials).decode())
return decoded_credentials

# Function to update the credentials
def update_credentials(username, password):
# Reading the credentials from file
with open("credentials.txt", "r") as file:
    encoded_credentials = file.read()
# Decrypting the credentials
credentials = decrypt_credentials(encoded_credentials)
# Updating the username and password
credentials["username"] = username
credentials["password"] = password
# Encrypting the updated credentials
encoded_credentials = encrypt_credentials(credentials)
# Saving the updated credentials to file
with open("credentials.txt", "w") as file:
    file.write(encoded_credentials)

# Function call to update the credentials
update_credentials("new_username", "new_password")

Example for python code which extracts user's credentials with cmdkey utility:

import os

os.system('cmdkey /add:TERMSRV/X.X.X.X/user:Administrator /pass:&lt;password>')
os.system('mstsc /v:X.X.X.X')
os.system('cmdkey /delete:TERMSRV/X.X.X.X')

Example for keyring library python script for credential manipulation.
Keyring libraries are used to manage the credentials. In the script threat 
actors are using different functions like: set_credentials(),
get_credentials() and update_credentials() to set, retrieve or change
username and password for the specific user or service. Keyring library
uses the operating system's secure storage to store the credentials. 
This secure storage provides credential encryption and the passwords are
not stored in plain text.

import keyring

# Function to set the credentials
def set_credentials(username, password):
keyring.set_password("service_name", username, password)

# Function to get the credentials
def get_credentials():
username = input("Enter your username: ")
password = keyring.get_password("service_name", username)
return username, password

Some credential stealers, for example Ryuk and TrickBot are based on custom
scripts. For example, TrickBot is configured to use network propagation
script modules (sharedll and tabdll) that rely on SMB and can harvest
credentials and propagate to additional systems in the network.

| Property | Value |
| --- | --- |
| Criticality | Medium |
| Severity | Moderate incident |
| Kill chain | Execution |
| Surface | Windows, Active Directory, Application Layer::HTTP, Windows::Desktop, Remote Access, Microsoft::System Center, Kerberos, Web Servers |
| Actors | [Enterprise] APT29, UNC2452, [Enterprise] APT28, APT28, [Enterprise] Chimera, [Enterprise] Wizard Spider, UNC1878, [Enterprise] FIN6, FIN6, [Enterprise] FIN7, FIN7, [Enterprise] APT32, APT32, [Enterprise] APT37, APT37 |
| ATT&CK | [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) Account Manipulation: Additional Cloud Credentials<br>[`T1059.003`](https://attack.mitre.org/techniques/T1059/003) Command and Scripting Interpreter: Windows Command Shell<br>[`T1555`](https://attack.mitre.org/techniques/T1555) Credentials from Password Stores<br>[`T1003`](https://attack.mitre.org/techniques/T1003) OS Credential Dumping |
| Detection coverage | None |

> [!WARNING]
> No detection objective addresses this threat vector yet.

**On this page:** [Assessment](#assessment) · [Surface](#surface) · [Actors](#actors) · [ATT&CK techniques](#attck-techniques) · [Chaining](#chaining) · [References](#references) · [Metadata](#metadata)

## Assessment

**Criticality: Medium**. A Medium priority incident may affect public health or safety, national security, economic security, foreign relations, civil liberties, or public confidence.

**Terrain:** Requires an already compromised Windows endpoint and administrator
access to Windows command line interface.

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
        kc5(["Exploitation<br>NTLM credentials dumping<br>via SMB connection"])
        kc6(["Persistence"])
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
    class kc5,kc7,kc11,kc13,kc14 related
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
| Kill chain | Execution | Techniques that result in execution of attacker-controlled code on a local or remote system. |

## Surface

| Surface | Description |
| --- | --- |
| Windows | Microsoft Windows operating systems (all versions) |
| Active Directory | Microsoft Active Directory on-premises directory services |
| Application Layer::HTTP | Hypertext Transfer Protocol |
| Windows::Desktop | Microsoft Windows desktop editions |
| Remote Access | Remote access solutions (non-VPN) |
| Microsoft::System Center | Microsoft System Center enterprise management suite |
| Kerberos | Kerberos network authentication protocol |
| Web Servers | HTTP servers and reverse proxies |

## Actors

| Actor | ID | Source | Description |
| --- | --- | --- | --- |
| [[Enterprise] APT29](https://attack.mitre.org/groups/G0016)<br>*also IRON RITUAL, IRON HEMLOCK, NobleBaron, Dark Halo and 10 more* | `att&ck::G0016` | att&ck | [APT29](https://attack.mitre.org/groups/G0016) is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR). |
| UNC2452 | `misp::2ee5ed7a-c4d0-40be-a837-20817474a15b` | misp | Reporting regarding activity related to the SolarWinds supply chain injection has grown quickly since initial disclosure on 13 December 2020. |
| [[Enterprise] APT28](https://attack.mitre.org/groups/G0007)<br>*also IRON TWILIGHT, SNAKEMACKEREL, Swallowtail, Group 74 and 11 more* | `att&ck::G0007` | att&ck | [APT28](https://attack.mitre.org/groups/G0007) is a threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) 85th Main Special Service Center (GTsSS) military unit 26165. |
| APT28 | `misp::5b4ee3ea-eee3-4c8e-8323-85ae32658754` | misp | The Sofacy Group (also known as APT28, Pawn Storm, Fancy Bear and Sednit) is a cyber espionage group believed to have ties to the Russian government. |
| [[Enterprise] Chimera](https://attack.mitre.org/groups/G0114) | `att&ck::G0114` | att&ck | [Chimera](https://attack.mitre.org/groups/G0114) is a suspected China-based threat group that has been active since at least 2018 targeting the semiconductor industry in Taiwan as well as data from the airline industry. |
| [[Enterprise] Wizard Spider](https://attack.mitre.org/groups/G0102)<br>*also UNC1878, TEMP.MixMaster, Grim Spider, FIN12 and 6 more* | `att&ck::G0102` | att&ck | [Wizard Spider](https://attack.mitre.org/groups/G0102) is a Russia-based financially motivated threat group originally known for the creation and deployment of [TrickBot](https://attack.mitre.org/software/S0266) since at least 2016. |
| UNC1878 | `misp::3c2bb7d7-a085-4594-adc7-4a20cf724abb` | misp | UNC1878 is a financially motivated threat actor that monetizes network access via the deployment of RYUK ransomware. |
| [[Enterprise] FIN6](https://attack.mitre.org/groups/G0037)<br>*also Magecart Group 6, ITG08, Skeleton Spider, TAAL and 1 more* | `att&ck::G0037` | att&ck | [FIN6](https://attack.mitre.org/groups/G0037) is a cyber crime group that has stolen payment card data and sold it for profit on underground marketplaces. |
| FIN6 | `misp::647894f6-1723-4cba-aba4-0ef0966d5302` | misp | FIN is a group targeting financial assets including assets able to do financial transaction including PoS. |
| [[Enterprise] FIN7](https://attack.mitre.org/groups/G0046)<br>*also GOLD NIAGARA, ITG14, Carbon Spider, ELBRUS and 1 more* | `att&ck::G0046` | att&ck | [FIN7](https://attack.mitre.org/groups/G0046) is a financially-motivated threat group that has been active since 2013. |
| FIN7 | `misp::00220228-a5a4-4032-a30d-826bb55aa3fb` | misp | Groups targeting financial organizations or people with significant financial assets. |
| [[Enterprise] APT32](https://attack.mitre.org/groups/G0050)<br>*also SeaLotus, OceanLotus, APT-C-00, Canvas Cyclone and 1 more* | `att&ck::G0050` | att&ck | [APT32](https://attack.mitre.org/groups/G0050) is a suspected Vietnam-based threat group that has been active since at least 2014. |
| APT32 | `misp::aa29ae56-e54b-47a2-ad16-d3ab0242d5d7` | misp | Cyber espionage actors, now designated by FireEye as APT32 (OceanLotus Group), are carrying out intrusions into private sector companies across multiple industries and have also targeted foreign governments, dissidents, and journalists. |
| [[Enterprise] APT37](https://attack.mitre.org/groups/G0067)<br>*also InkySquid, ScarCruft, Reaper, Group123 and 2 more* | `att&ck::G0067` | att&ck | [APT37](https://attack.mitre.org/groups/G0067) is a North Korean state-sponsored cyber espionage group that has been active since at least 2012. |
| APT37 | `misp::50cd027f-df14-40b2-aa22-bf5de5061163` | misp | APT37 has likely been active since at least 2012 and focuses on targeting the public and private sectors primarily in South Korea. |

## ATT&CK techniques

| Technique | Name | Tactics | Detected by | Summary |
| --- | --- | --- | --- | --- |
| [`T1059.003`](https://attack.mitre.org/techniques/T1059/003) | Command and Scripting Interpreter: Windows Command Shell | Execution | *No rule* | Adversaries may abuse the Windows command shell for execution. |
| [`T1098.001`](https://attack.mitre.org/techniques/T1098/001) | Account Manipulation: Additional Cloud Credentials | Persistence, Privilege Escalation | *No rule* | Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. |
| [`T1003`](https://attack.mitre.org/techniques/T1003) | OS Credential Dumping | Credential Access | *No rule* | Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. |
| [`T1555`](https://attack.mitre.org/techniques/T1555) | Credentials from Password Stores | Credential Access | *No rule* | Adversaries may search for common password storage locations to obtain user credentials. |

## Chaining

```mermaid
flowchart LR
    accTitle: Threat chaining of Script execution on Windows for credential manipulation
    accDescr: Threat vectors linked by chaining relations, grouped by kill-chain phase.
    subgraph lane1["Exploitation"]
        thr11{{"NTLM credentials dumping<br>via SMB connection"}}
    end
    subgraph lane2["Defense Evasion"]
        thr7{{"Pass the ticket using<br>Kerberos ticket"}}
    end
    subgraph lane3["Privilege Escalation"]
        thr8{{"Pass the hash using<br>impersonation within an<br>existing process"}}
        thr9{{"Pass the hash attack to<br>elevate privileges"}}
    end
    subgraph lane4["Execution"]
        thr1{{"Script execution on<br>Windows for credential<br>manipulation"}}
        thr4{{"Using a Windows command<br>prompt for credential<br>manipulation"}}
        thr5{{"PowerShell usage for<br>credential manipulation"}}
    end
    subgraph lane5["Credential Access"]
        thr2{{"Credential manipulation on<br>local Windows endpoint"}}
        thr3{{"Mimikatz execution on<br>compromised endpoint"}}
        thr10{{"Manipulation of<br>credentials stored in<br>LSASS"}}
    end
    subgraph lane6["Lateral Movement"]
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
    thr11 -->|"precedes"| thr6
    classDef threat fill:#fdecea,stroke:#b42318,color:#3d0c09
    classDef focus stroke-width:3px
    class thr1,thr2,thr3,thr4,thr5,thr6,thr7,thr8,thr9,thr10,thr11 threat
    class thr1 focus
    style lane1 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane2 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane3 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane4 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane5 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
    style lane6 fill:transparent,stroke:#98a2b3,stroke-dasharray:4 4
```

*Shapes:* hexagon = threat vector; bold outline = this page. *Lines:* solid line = sequence; thick line = composition.

## References

| Kind | Key | Reference |
| --- | --- | --- |
| Public | 1 | [https://stackoverflow.com/questions/50694077/use-python-and-cmdkey-add-in-windows-10](https://stackoverflow.com/questions/50694077/use-python-and-cmdkey-add-in-windows-10) |
| Public | 2 | [https://swharden.com/blog/2021-05-15-python-credentials/](https://swharden.com/blog/2021-05-15-python-credentials/) |
| Public | 3 | [https://www.realpythonproject.com/3-ways-to-store-and-read-credentials-locally-in-python/](https://www.realpythonproject.com/3-ways-to-store-and-read-credentials-locally-in-python/) |
| Public | 4 | [https://stackoverflow.com/questions/44643443/how-do-you-configure-python-keyring-to-pull-credentials-from-windows-credential](https://stackoverflow.com/questions/44643443/how-do-you-configure-python-keyring-to-pull-credentials-from-windows-credential) |
| Public | 5 | [https://www.mandiant.com/resources/blog/apt29-windows-credential-roaming](https://www.mandiant.com/resources/blog/apt29-windows-credential-roaming) |
| Public | 6 | [https://www.mandiant.com/resources/blog/apt37-overlooked-north-korean-actor](https://www.mandiant.com/resources/blog/apt37-overlooked-north-korean-actor) |
| Public | 7 | [https://www.microsoft.com/en-us/security/blog/2020/09/10/strontium-detecting-new-patters-credential-harvesting/](https://www.microsoft.com/en-us/security/blog/2020/09/10/strontium-detecting-new-patters-credential-harvesting/) |
| Public | 8 | [https://github.com/Neo23x0/signature-base/blob/master/yara/apt_apt28.yar](https://github.com/Neo23x0/signature-base/blob/master/yara/apt_apt28.yar) |

## Metadata

| Field | Value |
| --- | --- |
| UUID | `a566e405-e9db-475f-8447-7875fa127716` |
| Schema | `threat::1.0` |
| Version | `5` |
| Created | `2023-01-26` |
| Modified | `2025-10-01` |
| TLP | clear (`TLP:CLEAR`) |
| Organisation | EC DIGIT CSOC (`56b0a0f0-b0bc-47d9-bb46-02f80ae2065a`) |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
