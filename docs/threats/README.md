[Catalogue](../README.md)

# Threat vectors

Threat vectors: adversary behaviours, assessed and chained, with the detection coverage they have. 246 threat vectors.

## Initial Foothold

### Reconnaissance

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Azure - Gather Application Information](azure-gather-application-information.md) | High | Reconnaissance | `T1078.004`, `T1110`, `T1555` | `fe6827f2-efb4-43b3-9ca3-b7d417111b32` | 0 |
| [Azure - Gather Resource Data](azure-gather-resource-data.md) | High | Reconnaissance | `T1526`, `T1087`, `T1552.001`, `T1530` | `b1593e0b-1b3b-462d-9ab6-21d1c136469d` | 0 |
| [Azure - Gather Role Information](azure-gather-role-information.md) | High | Reconnaissance | `T1591.004`, `T1087.002`, `T1589.001`, `T1482` | `140907eb-c9fb-4330-9d71-656422388b2b` | 0 |
| [Azure - Gather User Information](azure-gather-user-information.md) | High | Reconnaissance | `T1589`, `T1087`, `T1078.004` | `2900d389-3098-49d3-8166-5b2612d03576` | 0 |
| [Azure - Gather Victim Data](azure-gather-victim-data.md) | High | Reconnaissance | `T1589`, `T1590`, `T1078.004` | `4e7eae8e-6615-41f2-bfe1-21a04f7a6088` | 0 |
| [Azure - Key Vault reconnaissance](azure-key-vault-reconnaissance.md) | High | Reconnaissance | `T1555.006`, `T1082`, `T1555` | `81338b90-f80c-40cc-8a57-ba97cdf86948` | 0 |
| [Azure - Port Mapping](azure-port-mapping.md) | High | Reconnaissance | `T1190`, `T1078`, `T1110` | `394dde97-4a8c-4b6a-8f8b-c6bf18a7a87f` | 0 |
| [Azure - Public Accessible Resource](azure-public-accessible-resource.md) | High | Reconnaissance | `T1580`, `T1046`, `T1133` | `9b41d6cf-de4d-44d1-97cc-f3671f4ee5ab` | 0 |
| [Azure - Storage Blobs Reconnaissance](azure-storage-blobs-reconnaissance.md) | High | Reconnaissance | `T1530`, `T1552`, `T1619`, `T1567`, `T1190` | `41f57a57-1ed6-407e-bb70-a0f6ab52af10` | 0 |
| [Azure - Storage container reconnaissance](azure-storage-container-reconnaissance.md) | High | Reconnaissance | `T1530`, `T1087.004`, `T1046` | `2d7ed070-e5c5-4796-b150-ea1d02ed1785` | 0 |
| [Data collection using SharpHound, SoapHound, Bloodhound and Azurehound](data-collection-using-sharphound-soaphound-bloodhound-and-azurehound.md) | High | Reconnaissance | `T1087`, `T1069`, `T1482`, `T1018`, `T1201` | `53063205-4404-4e6d-a2f5-d566c6085d96` | 0 |
| [Host information gathering in Linux systems](host-information-gathering-in-linux-systems.md) | Medium | Reconnaissance | `T1082` | `4f0f3e9c-8d61-422c-9c13-809aa75cab59` | 0 |
| [IP Discovery in Azure](ip-discovery-in-azure.md) | High | Reconnaissance | `T1078`, `T1526`, `T1528` | `777e22c5-e47d-42a2-a803-42a101dee575` | 0 |
| [System reconnaissance via shell commands in supply chain attack](system-reconnaissance-via-shell-commands-in-supply-chain-attack.md) | Medium | Reconnaissance | `T1082`, `T1016`, `T1033`, `T1057` | `bee6e973-b0d0-4735-a26a-003f39b8c08d` | 6 |
| [User information gathering in Linux systems](user-information-gathering-in-linux-systems.md) | Medium | Reconnaissance | `T1589` | `8bc82ff8-e106-4377-98f1-2cb912631ffa` | 0 |

### Delivery

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Axios npm supply chain compromise](axios-npm-supply-chain-compromise.md) | Severe | Delivery | `T1195.001`, `T1195.002`, `T1546.016`, `T1078`, `T1566.004`, `T1027.014`, `T1059.001`, `T1059.005`, `T1059.006`, `T1059.004`, `T1036.003`, `T1036.005`, `T1070.004`, `T1071.001`, `T1082`, `T1102.002`, `T1219` | `000790d9-06de-49af-893d-e4993abe6e38` | 7 |
| [Files retrieved via SMB connection](files-retrieved-via-smb-connection.md) | High | Delivery | `T1570`, `T1021.002`, `T1021.007` | `f79a55a2-95bf-446d-a667-1bcf00f1b9f1` | 0 |
| [GodFather Banking Trojan](godfather-banking-trojan.md) | High | Delivery | `T1055`, `T1497`, `T1056.001` | `46a79e6f-3df1-4332-a452-3f1fe83bdaf3` | 0 |
| [Malicious container image deployed](malicious-container-image-deployed.md) | High | Delivery | `T1525`, `T1204.003` | `8934c19a-954b-4dce-8081-0a6acca599f6` | 0 |
| [Mobile device compromised by spyware app](mobile-device-compromised-by-spyware-app.md) | High | Delivery | `T1512`, `T1582`, `T1513`, `T1517`, `T1429`, `T1643` | `99c78650-8e19-4756-90fb-2573242577ca` | 0 |
| [Notepad++ supply chain attack](notepad-supply-chain-attack.md) | Severe | Delivery | `T1195.002`, `T1071`, `T1059`, `T1574` | `8b7cae6f-b6cf-4414-9cdc-fe8c8ee7ee22` | 6 |
| [Shai-Hulud npm and PyPI supply chain compromise](shai-hulud-npm-and-pypi-supply-chain-compromise.md) | Severe | Delivery | `T1195.001`, `T1195.002`, `T1546.016`, `T1059.007`, `T1059.006`, `T1552.001`, `T1550.001`, `T1567.002`, `T1071.001`, `T1078`, `T1027`, `T1547`, `T1485` | `59548b96-9b01-414c-badd-c0bf2ab40d9a` | 15 |
| [Social engineering attack using Microsoft Teams](social-engineering-attack-using-microsoft-teams.md) | Medium | Delivery | `T1199` | `06c60af1-5fa8-493c-bf9b-6b2e215819f1` | 0 |
| [Spearphishing Attachment](spearphishing-attachment.md) | Medium | Delivery | `T1566.001` | `dd5d942c-bac4-4000-b9a6-ca4fef6cfb84` | 0 |
| [Spearphishing Link](spearphishing-link.md) | Medium | Delivery | `T1566.002`, `T1036`, `T1656` | `1a68b5eb-0112-424d-a21f-88dda0b6b8df` | 0 |
| [Spearphishing with an attachment extension .rdp](spearphishing-with-an-attachment-extension-rdp.md) | High | Delivery | `T1566.001`, `T1204.002`, `T1036` | `58b98d75-fc63-4662-8908-a2a7f4200902` | 0 |
| [Use of customervoice.microsoft.com to host Phishing domains](use-of-customervoice-microsoft-com-to-host-phishing-domains.md) | Low | Delivery | `T1566.002`, `T1566.003` | `cef11e0a-32c7-46c6-8c9c-667d0f1055e2` | 0 |

### Social Engineering

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Illicit VPC peering requests](illicit-vpc-peering-requests.md) | Low | Social Engineering | `T1078.004`, `T1599` | `cf14af27-ea36-4306-9134-8d9ccb69a617` | 0 |
| [Impersonate IT support via a spoofed phone call to deceive a victim and gain a remote access](impersonate-it-support-via-a-spoofed-phone-call-to-deceive-a-victim-and-gain-a-remote-access.md) | Medium | Social Engineering | `T1624`, `T1566`, `T1566.004`, `T1210`, `T1033`, `T1016`, `T1219`, `T1078`, `T1105` | `c4456134-df7b-4969-b5ff-a24794996890` | 0 |
| [Phishing with Azure AD B2B Collaboration](phishing-with-azure-ad-b2b-collaboration.md) | High | Social Engineering | `T1566` | `f9a6f927-d08c-40c1-85af-01331c471def` | 0 |
| [Social engineering without attachment or URL](social-engineering-without-attachment-or-url.md) | High | Social Engineering | `T1589.001` | `0cdaee96-8595-4f3f-ba07-758b8be9d359` | 0 |

### Exploitation

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Adversary publishing malicious NPM packages to compromise software](adversary-publishing-malicious-npm-packages-to-compromise-software.md) | Low | Exploitation | `T1195`, `T1082`, `T1546.016`, `T1036` | `d24f2b4a-80fc-4ee7-9293-3f6e9e3bbbe4` | 0 |
| [authentication bypass on Ivanti Connect Secure appliances](authentication-bypass-on-ivanti-connect-secure-appliances.md) | Severe | Exploitation | `T1011`, `T1041`, `T1070`, `T1190` | `810057c6-cb84-41e4-add4-ae56b52c8ab7` | 0 |
| [Chrysalis backdoor deployment via DLL sideloading](chrysalis-backdoor-deployment-via-dll-sideloading.md) | Severe | Exploitation | `T1574`, `T1071`, `T1055`, `T1027` | `bc95c747-ede2-4c16-a6b4-506b305e744a` | 6 |
| [Client-controlled session state authentication bypass](client-controlled-session-state-authentication-bypass.md) | High | Exploitation | `T1190` | `38adba1e-0961-4417-bd84-33fa9c42439f` | 4 |
| [Command injection on web components of Ivanti Connect Secure appliances](command-injection-on-web-components-of-ivanti-connect-secure-appliances.md) | Severe | Exploitation | `T1190` | `4b1c47ee-f45a-4b89-98e7-e943bcd5dd19` | 0 |
| [Compromised software packages](compromised-software-packages.md) | High | Exploitation | `T1546.016`, `T1195` | `1c1c9665-a30e-479b-bd80-1afb7b53ac83` | 0 |
| [Container privilege escalation via kernel or container runtime exploit](container-privilege-escalation-via-kernel-or-container-runtime-exploit.md) | High | Exploitation | `T1068`, `T1611` | `025c73c6-f1a6-4382-a64f-38cfe81f8dc6` | 0 |
| [DLL Execution over Rundll32](dll-execution-over-rundll32.md) | Severe | Exploitation | `T1218.011` | `f3a392f7-3268-4c54-8bfa-8117b784f520` | 0 |
| [GoGra backdoor](gogra-backdoor.md) | High | Exploitation | `T1134`, `T1027`, `T1059.003`, `T1204.002` | `f2c59a8e-3b1f-4a99-80f0-3675b8c1f184` | 0 |
| [Grager backdoor](grager-backdoor.md) | High | Exploitation | `T1071`, `T1105`, `T1059` | `662af2da-7017-4899-88fc-e77617a15130` | 0 |
| [Malicious Software Dependencies Faking Known Packages](malicious-software-dependencies-faking-known-packages.md) | Medium | Exploitation | `T1195` | `78683822-44dc-41ac-8fef-b5f0968743c9` | 0 |
| [MoonTag backdoor](moontag-backdoor.md) | Medium | Exploitation | `T1219`, `T1036`, `T1574.001` | `4110c951-3120-49fb-b54b-3d3aa896296b` | 0 |
| [NTLM credentials dumping via SMB connection](ntlm-credentials-dumping-via-smb-connection.md) | High | Exploitation | `T1187`, `T1190`, `T1068`, `T1212` | `02311e3e-b7b8-4369-9e1e-74c0a844ae0f` | 0 |
| [ProShow vulnerability exploitation for payload delivery](proshow-vulnerability-exploitation-for-payload-delivery.md) | High | Exploitation | `T1203`, `T1055`, `T1105` | `23d06aa7-f6d5-44ee-be8f-e6de2f495bd9` | 6 |
| [Unauthorized account provisioning via exposed registration flow](unauthorized-account-provisioning-via-exposed-registration-flow.md) | High | Exploitation | `T1190`, `T1136` | `3d7dada6-5f9d-4f67-952e-faa2ab794fde` | 4 |

### Persistence

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Abnormal Windows service creation or modification attempt](abnormal-windows-service-creation-or-modification-attempt.md) | Medium | Persistence | `T1543.003`, `T1112`, `T1055` | `f16deda4-65b1-4825-8042-fe15524d0ce1` | 0 |
| [Abuse of 'Always-on VPN' feature on mobile device](abuse-of-always-on-vpn-feature-on-mobile-device.md) | High | Persistence | `T1133`, `T1078`, `T1195`, `T1199` | `80329dfd-eb12-49da-9f20-565758b55eab` | 0 |
| [Abuse Windows Utilities to Enable Persistence](abuse-windows-utilities-to-enable-persistence.md) | High | Persistence | `T1547.001`, `T1218` | `66277f27-d57b-47f8-bc9c-b024c7cd1313` | 0 |
| [Alteration of sshd_config file](alteration-of-sshd-config-file.md) | High | Persistence | `T1098.004` | `b32ced71-138b-4076-8376-4f13161af4b0` | 0 |
| [Azure - App registration persistence](azure-app-registration-persistence.md) | High | Persistence | `T1098`, `T1566.003` | `5d43ef75-4637-4a75-b1ed-6716052cff0e` | 0 |
| [Azure - External Entity Access](azure-external-entity-access.md) | High | Persistence | `T1133`, `T1484.002`, `T1078.004` | `31e7f292-8370-4255-861d-edd68ed8b7b0` | 0 |
| [Azure - Key Vault persistence](azure-key-vault-persistence.md) | High | Persistence | `T1098.001`, `T1548`, `T1555.006` | `bcf3bb96-ed97-4853-98ab-937c2d214f4e` | 0 |
| [Azure - Policy with DeployIfNotExists definition](azure-policy-with-deployifnotexists-definition.md) | High | Persistence | `T1098`, `T1078.004`, `T1578` | `37f24c48-4a38-4682-aa76-5845ed2d6890` | 0 |
| [Cron manipulation](cron-manipulation.md) | High | Persistence | `T1053.003` | `22c2fc38-93f5-41ee-be2d-a7737fa2b936` | 0 |
| [Direct modification of registry keys to tamper scheduled task](direct-modification-of-registry-keys-to-tamper-scheduled-task.md) | Medium | Persistence | `T1112`, `T1543`, `T1543.003`, `T1053.005` | `efe13bd7-c621-423b-b226-9b536766a252` | 0 |
| [Google Calendar service as C2](google-calendar-service-as-c2.md) | Medium | Persistence | `T1566.002`, `T1204.002`, `T1190` | `3f0b4b8e-6017-406a-9461-740d542d0917` | 0 |
| [Local user account added](local-user-account-added.md) | High | Persistence | `T1136.001` | `e2d8ce6b-f21e-4444-a828-0c6b722a9c93` | 0 |
| [Malicious kernel module](malicious-kernel-module.md) | High | Persistence | `T1547.006`, `T1014` | `83343a35-daa0-41a2-ae09-6876b3ef9c11` | 0 |
| [Paragon Spyware](paragon-spyware.md) | High | Persistence | `T1430`, `T1636.003`, `T1189`, `T1513`, `T1633`, `T1068` | `e1741a76-3df1-430a-8dda-5c6bc9c3e1dd` | 0 |
| [Persistence through automation runbooks in Azure](persistence-through-automation-runbooks-in-azure.md) | High | Persistence | `T1098`, `T1204` | `50c7e353-ac1c-48a7-8c98-2515b45f31f4` | 0 |
| [Persistence with Azure Automanage Machine Configuration](persistence-with-azure-automanage-machine-configuration.md) | Medium | Persistence | `T1484.001` | `23f6a192-a25d-48b8-a235-7bb55e483682` | 0 |
| [RayInitiator GRUB bootkit persistence on Cisco ASA](rayinitiator-grub-bootkit-persistence-on-cisco-asa.md) | Severe | Persistence | `T1542.003`, `T1601.001`, `T1542.001` | `a6f331e0-292d-4d83-87a9-46aa149555dd` | 4 |
| [Registry autorun persistence from temporary folders](registry-autorun-persistence-from-temporary-folders.md) | High | Persistence | `T1547.001` | `55eaa437-5a25-4c29-b1fc-9c0fba4a18ad` | 6 |
| [Scheduled task created on remote endpoint](scheduled-task-created-on-remote-endpoint.md) | Medium | Persistence | `T1053`, `T1053.005` | `d11bfb38-3a0c-4e38-a973-efa2da1e8a73` | 0 |
| [Scheduled task manipulation using Azure Portal](scheduled-task-manipulation-using-azure-portal.md) | High | Persistence | `T1053.005`, `T1651` | `437a43b9-6344-45a9-915b-d733d23173ae` | 0 |
| [Scheduled tasks to maintain persistence in registry](scheduled-tasks-to-maintain-persistence-in-registry.md) | Medium | Persistence | `T1053.005`, `T1112` | `5e66f826-4c4b-4357-b9c5-2f40da207f34` | 0 |
| [Unauthorized changes on shell configuration files](unauthorized-changes-on-shell-configuration-files.md) | High | Persistence | `T1546.004` | `97589310-35d6-4e7d-a8b5-2d6cfc6375f4` | 0 |
| [VBS script creates a scheduled task](vbs-script-creates-a-scheduled-task.md) | High | Persistence | `T1569.002`, `T1053`, `T1082`, `T1005`, `T1112`, `T1053.005` | `53ca52ed-a7e7-4094-95ec-b4ef522dc689` | 0 |
| [Web Shell Attacks](web-shell-attacks.md) | High | Persistence | `T1505.003` | `4d6104e3-10d4-4a12-b081-d937df848891` | 0 |
| [Windows startup folder abused by malware](windows-startup-folder-abused-by-malware.md) | High | Persistence | `T1547.001` | `cce22952-735a-4255-8319-e5e44aef9d85` | 0 |

### Defense Evasion

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [AAA bypass for unauthorized access on network devices](aaa-bypass-for-unauthorized-access-on-network-devices.md) | Severe | Defense Evasion | `T1562.001`, `T1562`, `T1556`, `T1550` | `53389577-fd8d-4ce6-9852-8365ed947c17` | 4 |
| [access to management plane of security, network, or endpoint management appliances](access-to-management-plane-of-security-network-or-endpoint-management-appliances.md) | Severe | Defense Evasion | `T1027`, `T1068`, `T1070`, `T1070.003`, `T1070.004`, `T1078`, `T1140`, `T1202`, `T1222`, `T1497`, `T1497.001` | `63ab0120-28bc-4081-8184-c45d68b144b2` | 0 |
| [Android attack using app running on emulator](android-attack-using-app-running-on-emulator.md) | High | Defense Evasion | `T1626`, `T1633`, `T1417`, `T1635`, `T1426`, `T0869`, `T1641` | `4a4a7c81-ca98-4761-8f23-7ef6354e9d1c` | 0 |
| [AppLocker bypass using DLLs](applocker-bypass-using-dlls.md) | High | Defense Evasion | `T1218` | `a73c2506-8584-4c0b-bfdc-52e33c8bd229` | 0 |
| [AppLocker enumerating policy bypass](applocker-enumerating-policy-bypass.md) | High | Defense Evasion | `T1218` | `9a1aeae5-912e-492c-b5d4-8bce91a95dae` | 0 |
| [AWS Stop Logging CloudTrail](aws-stop-logging-cloudtrail.md) | Low | Defense Evasion | `T1562.008` | `d370aaea-c3e5-4d58-a6c9-3d1a7ffe50e3` | 0 |
| [Change the audit policy to disable Windows event logging](change-the-audit-policy-to-disable-windows-event-logging.md) | Medium | Defense Evasion | `T1562.002` | `36694031-a3d8-474e-b0e6-f44ba94c2a22` | 0 |
| [Disable swapping paging devices](disable-swapping-paging-devices.md) | High | Defense Evasion | `T1562.001` | `497ccceb-c012-4830-aa61-4a046e7b6ce9` | 0 |
| [Disable Windows event logging through PowerShell](disable-windows-event-logging-through-powershell.md) | Medium | Defense Evasion | `T1562.002` | `e5e4397f-eea4-423b-8b71-9b30d34a9d59` | 0 |
| [Disabling of Windows event logging through registry entries](disabling-of-windows-event-logging-through-registry-entries.md) | Medium | Defense Evasion | `T1562.002` | `dbbeb66b-cb18-4055-8af4-808a8efdc748` | 0 |
| [Hide Artifacts using NTFS File Attributes](hide-artifacts-using-ntfs-file-attributes.md) | High | Defense Evasion | `T1564.004` | `d15bff6c-b902-4975-ad3a-7a18f3026aca` | 0 |
| [HTML smuggling technique](html-smuggling-technique.md) | Medium | Defense Evasion | `T1190`, `T1189`, `T1204`, `T1027.006` | `c7ed4fad-a58f-47da-9938-4a673526b3f4` | 0 |
| [Jailbreak Tools for iOS](jailbreak-tools-for-ios.md) | High | Defense Evasion | `T1630.003`, `T1398` | `024a10fb-fc65-485b-9d7c-98a2372d75c0` | 0 |
| [Linux kernel module injection from container](linux-kernel-module-injection-from-container.md) | High | Defense Evasion | `T1547.006` | `dcccd7e5-9d3f-4b36-853a-5cd18a7ef752` | 0 |
| [LNK files downloaded on a workstation](lnk-files-downloaded-on-a-workstation.md) | Medium | Defense Evasion | `T1566.002`, `T1027`, `T1204` | `3088db32-843b-439f-9374-f8c04a82b2ec` | 0 |
| [Modify Microsoft Sentinel Data Connector to impair Detections](modify-microsoft-sentinel-data-connector-to-impair-detections.md) | Severe | Defense Evasion | `T1562.008` | `48432b70-77c4-4f5a-9d66-75764c1777c6` | 0 |
| [New Windows access token creation](new-windows-access-token-creation.md) | High | Defense Evasion | `T1134.003` | `1962f0c7-2f2f-4b4c-bab0-733af8033595` | 0 |
| [Obfuscate binaries through PowerShell commands](obfuscate-binaries-through-powershell-commands.md) | Medium | Defense Evasion | `T1190`, `T1027.013`, `T1027.002`, `T1059.001` | `a3df7d01-5fd9-4522-8eaf-f28895046b7d` | 0 |
| [Pass the ticket using Kerberos ticket](pass-the-ticket-using-kerberos-ticket.md) | High | Defense Evasion | `T1550.003` | `03cc9593-e7cf-484b-ae9c-684bf6f7199f` | 0 |
| [Possible Smart App Control Evasion Attempt](possible-smart-app-control-evasion-attempt.md) | High | Defense Evasion | `T1112`, `T1195`, `T1204` | `dcf021a5-2846-40b4-8189-2695a7a32b9a` | 0 |
| [Powershell with encoded payload passed to cmdline](powershell-with-encoded-payload-passed-to-cmdline.md) | Medium | Defense Evasion | `T1027.010`, `T1059`, `T1059.001`, `T1140`, `T1068` | `bdc58fee-8da6-4fc9-8fbd-30f8fd156bc7` | 3 |
| [SharePoint ToolShell vulnerabilities](sharepoint-toolshell-vulnerabilities.md) | High | Defense Evasion | `T1190`, `T1212`, `T1078` | `55227203-38dc-406b-943a-9c1c6023d1cd` | 0 |
| [Switching off forced signed commits for GitHub repository](switching-off-forced-signed-commits-for-github-repository.md) | High | Defense Evasion | `T1562` | `cd1baed8-3ea8-42e1-a27d-9da9ddb2f5b8` | 0 |
| [Tampering system firewall on endpoint](tampering-system-firewall-on-endpoint.md) | High | Defense Evasion | `T1562.004` | `be73532a-1994-4db2-945e-ccdf586e2551` | 0 |
| [Unusual use of archiving tools](unusual-use-of-archiving-tools.md) | Low | Defense Evasion | `T1036`, `T1027`, `T1070` | `a1e8f8b3-48ef-4559-a3a0-ecaed496d5f3` | 0 |
| [Virtual machine deployment detection evasion technique](virtual-machine-deployment-detection-evasion-technique.md) | Medium | Defense Evasion | `T1497` | `60bd6a35-3a71-47c2-8110-4562fb40976c` | 0 |
| [Windows Explorer Manipulation via Registry Modification](windows-explorer-manipulation-via-registry-modification.md) | High | Defense Evasion | `T1112`, `T1547.001` | `8e5c12f1-cd48-417c-a9c9-883212bf98b6` | 0 |
| [Windows system links used for file redirection attack](windows-system-links-used-for-file-redirection-attack.md) | High | Defense Evasion | `T1562`, `T1027.012` | `9fc6fdcd-c06e-4f7b-8562-a6753d8be683` | 0 |
| [Windows User Account Control (UAC) bypass](windows-user-account-control-uac-bypass.md) | High | Defense Evasion | `T1548.002` | `d5add960-1b86-41d4-869a-1defd392c8f9` | 0 |

### Command & Control

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Azure - Lateral movement abusing Cross-Tenant Synchronization](azure-lateral-movement-abusing-cross-tenant-synchronization.md) | High | Command & Control | `T1021.007` | `2fd1cddb-c66d-4a99-9779-31e32b67495e` | 0 |
| [C2 domains point to non-routable IP addresses](c2-domains-point-to-non-routable-ip-addresses.md) | High | Command & Control | `T1568` | `ddab407e-d09d-4804-a4af-c11213553146` | 0 |
| [Cobalt Strike Beacon deployment via Metasploit downloader](cobalt-strike-beacon-deployment-via-metasploit-downloader.md) | Severe | Command & Control | `T1071.001`, `T1573.001`, `T1105`, `T1059` | `7c4d9a2e-8f3b-4e6a-9d1c-5a7b8e2f4d3a` | 6 |
| [ICMP tasking with TCP response on network devices](icmp-tasking-with-tcp-response-on-network-devices.md) | High | Command & Control | `T1095`, `T1571`, `T1573.001`, `T1573.002`, `T1480.001` | `2a5faf22-c526-4d49-81b9-6a7b895de58b` | 3 |
| [LINE VIPER shellcode loader on Cisco ASA](line-viper-shellcode-loader-on-cisco-asa.md) | Severe | Command & Control | `T1059.008`, `T1014`, `T1562.001`, `T1562`, `T1202`, `T1040`, `T1480.001` | `b6175f16-2b61-4116-bd97-de54b02b197e` | 8 |
| [LOLC2 service abuse via temp.sh](lolc2-service-abuse-via-temp-sh.md) | Medium | Command & Control | `T1071.001`, `T1567.002`, `T1082` | `bf30d882-9b96-403a-9a47-83a2981fc526` | 6 |
| [Reverse shell or remote session from compromised host](reverse-shell-or-remote-session-from-compromised-host.md) | High | Command & Control | `T1071.001`, `T1571`, `T1572`, `T1059` | `157710ff-962d-4fa3-a516-ac5883f2d5ef` | 0 |
| [WebVPN authentication abuse for C2 on Cisco ASA](webvpn-authentication-abuse-for-c2-on-cisco-asa.md) | High | Command & Control | `T1071.001`, `T1573.001`, `T1573.002`, `T1090` | `fcc552fb-b4d1-4b47-b366-104ec4d806ef` | 4 |

## Network Propagation

### Discovery

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Abusing Lolbins to Enumerate Local and Domain Accounts and Groups](abusing-lolbins-to-enumerate-local-and-domain-accounts-and-groups.md) | High | Discovery | `T1087.001`, `T1087.002`, `T1069.001`, `T1069.002` | `3b1026c6-7d04-4b91-ba6f-abc68e993616` | 0 |
| [Abusing Lolbins to Enumerate Network Configuration](abusing-lolbins-to-enumerate-network-configuration.md) | High | Discovery | `T1016` | `fc858766-0618-4a4f-973c-526402a83582` | 0 |
| [BRICKSTORM file manager exposes end-user's HTTP APIs and UI](brickstorm-file-manager-exposes-end-user-s-http-apis-and-ui.md) | High | Discovery | `T1190`, `T1204`, `T1071.001`, `T1082`, `T1588`, `T1552` | `5e6af460-db12-4278-b44d-7a7a3fa7fe76` | 0 |
| [Network service discovery](network-service-discovery.md) | Medium | Discovery | `T1046` | `fd0542bd-1541-42a7-8c07-0e073a198a53` | 0 |
| [Process discovery](process-discovery.md) | High | Discovery | `T1057` | `cc7dd57f-8d9e-451f-8ec7-4bb2ad10e96c` | 0 |
| [Web Path Traversal Attack](web-path-traversal-attack.md) | High | Discovery | `T1083` | `b330d3a8-1783-4210-9fec-11e6ecfe135e` | 0 |
| [Windows User and Group Enumeration with specific tools](windows-user-and-group-enumeration-with-specific-tools.md) | High | Discovery | `T1087.002` | `fe243f7f-ffc5-49c0-94e6-293ae2411ad6` | 0 |

### Privilege Escalation

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Abuse of environment variable to hijack library functions](abuse-of-environment-variable-to-hijack-library-functions.md) | High | Privilege Escalation | `T1574.006` | `4d0bd987-1430-4433-9b58-a71ba8798435` | 0 |
| [Abuse of Getsystem command for privilege escalation](abuse-of-getsystem-command-for-privilege-escalation.md) | High | Privilege Escalation | `T1134.002` | `49625e57-94e0-4185-8466-ac68fe15b7e1` | 0 |
| [Abuse of special permission via chmod on files](abuse-of-special-permission-via-chmod-on-files.md) | High | Privilege Escalation | `T1548.001` | `52cd3405-ddd8-40cd-be83-640a21c2b4c4` | 0 |
| [Access token manipulation](access-token-manipulation.md) | High | Privilege Escalation | `T1098` | `2404055a-10f8-4c50-9e9b-0f26756e7838` | 0 |
| [Admin SMB shares privilege escalation exploit](admin-smb-shares-privilege-escalation-exploit.md) | Medium | Privilege Escalation | `T1210`, `T1078`, `T1021.002`, `T1570` | `02810748-52b5-4d3a-a788-29a948538cd2` | 0 |
| [Adversary abuses sudo elevation control mechanism](adversary-abuses-sudo-elevation-control-mechanism.md) | High | Privilege Escalation | `T1548` | `422098a7-567e-47fe-9e92-9fd3ec6df768` | 0 |
| [AppLocker bypass](applocker-bypass.md) | High | Privilege Escalation | `T1218` | `197c06c8-7959-4e28-9ede-b3e7b6f13442` | 0 |
| [Azure - Elevated Access Toggle](azure-elevated-access-toggle.md) | High | Privilege Escalation | `T1078.004`, `T1098.003`, `T1548.005` | `10a89280-d42e-446d-9f8d-840b1218f532` | 0 |
| [Azure - Local Resource Hijack](azure-local-resource-hijack.md) | High | Privilege Escalation | `T1496`, `T1098.001`, `T1078.004` | `85c8e0dd-b012-402d-bb09-5d354c16ebb9` | 0 |
| [Azure - Principal Impersonation](azure-principal-impersonation.md) | High | Privilege Escalation | `T1098.001`, `T1078.004`, `T1548` | `bb2501d5-99c7-44a6-ac5a-9510102d6611` | 0 |
| [Azure - Privileged Identity Management Role](azure-privileged-identity-management-role.md) | High | Privilege Escalation | `T1078`, `T1548`, `T1543`, `T1098` | `fa381d6e-92cd-4c96-a340-24df7b21e2b7` | 0 |
| [Azure AD Connect abuse](azure-ad-connect-abuse.md) | High | Privilege Escalation | `T1556.007`, `T1098.001`, `T1078.004` | `c698fc79-3ed6-44a7-a9d7-bc447600e4c3` | 0 |
| [Azure app registration - privilege escalation](azure-app-registration-privilege-escalation.md) | High | Privilege Escalation | `T1098`, `T1068` | `c7e260d8-d391-41eb-be1a-7f276c99b383` | 0 |
| [Change file owner to a privileged account](change-file-owner-to-a-privileged-account.md) | High | Privilege Escalation | `T1222` | `682bf600-ec3e-4780-9f8f-8305ac602bef` | 0 |
| [Cloud IAM role assumption](cloud-iam-role-assumption.md) | Severe | Privilege Escalation | `T1098.003` | `f1dc4341-eb45-4d07-8075-b1a6b227cc76` | 0 |
| [Duplicate an access token in a new process to elevate privileges](duplicate-an-access-token-in-a-new-process-to-elevate-privileges.md) | High | Privilege Escalation | `T1134.002` | `349348ca-66f5-41d2-8610-6bb61556d773` | 0 |
| [Pass the hash attack to elevate privileges](pass-the-hash-attack-to-elevate-privileges.md) | High | Privilege Escalation | `T1550.002` | `4472e2b0-3dca-4d84-aab0-626fcba04fce` | 0 |
| [Pass the hash using impersonation within an existing process](pass-the-hash-using-impersonation-within-an-existing-process.md) | High | Privilege Escalation | `T1550.002` | `479a8b31-5f7e-4fd6-94ca-a5556315e1b8` | 0 |
| [Passing SeDebugPrivilege to AdjustTokenPrivilege API elevating privileges of a running process](passing-sedebugprivilege-to-adjusttokenprivilege-api-elevating-privileges-of-a-running-process.md) | Medium | Privilege Escalation | `T1134.001` | `5d373113-18f9-41bb-bdde-3abbfa53cb86` | 0 |
| [Use of legitimate still vulnerable drivers to elevate privileges](use-of-legitimate-still-vulnerable-drivers-to-elevate-privileges.md) | High | Privilege Escalation | `T1547.006`, `T1068`, `T1547` | `a5761988-391d-4cd3-8ade-690bd3315943` | 0 |

### Execution

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Abuse of Microsoft Office Applications](abuse-of-microsoft-office-applications.md) | Medium | Execution | `T1059.005`, `T1204.002`, `T1137`, `T1203` | `b663b684-a80f-4570-89b6-2f7faa16fece` | 0 |
| [Abuse of mshta](abuse-of-mshta.md) | High | Execution | `T1218.005` | `767f10bd-1947-44e3-b999-5fbf50d99027` | 0 |
| [Abuse of Windows Utilities](abuse-of-windows-utilities.md) | Medium | Execution | `T1218`, `T1197`, `T1218.004`, `T1563`, `T1140`, `T1218.010`, `T1218.005` | `d5039f2c-9fcc-4ba3-ad6a-da8c891ba745` | 0 |
| [Abuse Windows Utilities to Side-Load Malicious DLLs](abuse-windows-utilities-to-side-load-malicious-dlls.md) | Medium | Execution | `T1574.001` | `86f62c3a-6556-4a64-a9f5-a79168ad42d9` | 0 |
| [Azure - Managed Device Scripting](azure-managed-device-scripting.md) | High | Execution | `T1059`, `T1021`, `T1078` | `4d9cc646-debc-477b-93cb-4ea74c47c02c` | 0 |
| [Azure - Unmanaged Scripting](azure-unmanaged-scripting.md) | High | Execution | `T1059`, `T1078`, `T1204` | `0815bc77-169d-4320-aa32-770cf062509a` | 0 |
| [Azure - Virtual Machine Scripting](azure-virtual-machine-scripting.md) | High | Execution | `T1059`, `T1078`, `T1204` | `3435c5fd-1069-40ee-ae79-54c672ce454d` | 0 |
| [Azure DevOps pipelines](azure-devops-pipelines.md) | High | Execution | `T1190`, `T1528`, `T1078`, `T1195.001` | `490a5d5d-5880-45bd-a05d-176878e0ae24` | 0 |
| [Changes to Azure infrastructure deployed through Azure CLI](changes-to-azure-infrastructure-deployed-through-azure-cli.md) | Baseline - Negligible | Execution | `T1059` | `60c5b065-7d06-4697-850f-c2f80765f10b` | 0 |
| [Code execution via custom script extensions in Azure](code-execution-via-custom-script-extensions-in-azure.md) | High | Execution | `T1555`, `T1190`, `T1204` | `61ddc240-e5a6-4ca8-ae77-6b471b498913` | 0 |
| [Credential manipulation on remote Windows endpoint](credential-manipulation-on-remote-windows-endpoint.md) | Medium | Execution | `T1098.001`, `T1003` | `cfc6369a-e3df-4827-bb0d-969342f1558c` | 0 |
| [Deletion of Security Descriptor (SD) value in registry for scheduled task](deletion-of-security-descriptor-sd-value-in-registry-for-scheduled-task.md) | Medium | Execution | `T1053.005` | `e2b93649-44d7-4007-9592-3baf79cd2b33` | 0 |
| [Deletion of Tasks or Tree registry keys in scheduled task hives](deletion-of-tasks-or-tree-registry-keys-in-scheduled-task-hives.md) | Medium | Execution | `T1053.005`, `T1564` | `d2ca077d-6ec6-4442-bdc5-b1822e9f4ae8` | 0 |
| [Deletion of Windows Scheduled Task XML file](deletion-of-windows-scheduled-task-xml-file.md) | Medium | Execution | `T1053.005`, `T1564` | `3c4d13c9-d40f-4f97-b8fa-607b6f7ad263` | 0 |
| [Download and Execute Payloads with Windows Utilities](download-and-execute-payloads-with-windows-utilities.md) | Medium | Execution | `T1105`, `T1218` | `765be5d9-4f79-4e3d-b894-fa428f285ab5` | 0 |
| [iOS Trojan harvesting facial recognition data](ios-trojan-harvesting-facial-recognition-data.md) | High | Execution | `T1566.001`, `T1566.002`, `T1078`, `T1404` | `9e93dc4d-486b-43b7-aab7-d3a336a6a72e` | 0 |
| [Leverage Windows Utilities for Proxy Execution of Malicious Code](leverage-windows-utilities-for-proxy-execution-of-malicious-code.md) | Medium | Execution | `T1218` | `426a0ab5-66e7-4149-82b0-6357a1cf4b4b` | 0 |
| [Lua interpreter shellcode execution](lua-interpreter-shellcode-execution.md) | High | Execution | `T1059.010`, `T1055.001`, `T1106` | `bc365789-bdbb-4e78-b2ae-b097a7ccd35f` | 6 |
| [Malicious Code Execution with Windows Utilities](malicious-code-execution-with-windows-utilities.md) | Medium | Execution | `T1218.005`, `T1218.010` | `d5892ae6-d022-4ac8-858c-c2756067cdac` | 0 |
| [Malicious NSIS installer deployment](malicious-nsis-installer-deployment.md) | High | Execution | `T1204.002`, `T1059` | `52462685-bebb-4e86-94b0-fd46aeacb085` | 6 |
| [PowerShell usage for credential manipulation](powershell-usage-for-credential-manipulation.md) | Medium | Execution | `T1098.001`, `T1059.001` | `e3d7cb59-7aca-4c3d-b488-48c785930b6d` | 0 |
| [Scheduled task creation using Azure CloudShell](scheduled-task-creation-using-azure-cloudshell.md) | Medium | Execution | `T1053.005` | `670504aa-cfb8-4d1f-a5ad-16193822085f` | 0 |
| [Scheduled task manipulation using Azure CLI](scheduled-task-manipulation-using-azure-cli.md) | High | Execution | `T1053`, `T1053.005`, `T1053.003`, `T1059`, `T1078`, `T1136` | `edfe43fd-4a92-4f2d-a733-40e235be1b25` | 0 |
| [Scheduled tasks created with command line](scheduled-tasks-created-with-command-line.md) | Medium | Execution | `T1053.005` | `2b560980-d4c6-428c-963f-697e7e29938c` | 0 |
| [Scheduled tasks created with PowerShell](scheduled-tasks-created-with-powershell.md) | Medium | Execution | `T1053.005` | `a5f631c3-6fb0-484f-89e4-c8b2e038db8f` | 0 |
| [Scheduled tasks created with taskschlr.exe](scheduled-tasks-created-with-taskschlr-exe.md) | Medium | Execution | `T1053.005` | `24503678-9a1b-4af3-9837-a90bf47b7dda` | 0 |
| [Scheduled tasks to connect to adversarial infrastructure](scheduled-tasks-to-connect-to-adversarial-infrastructure.md) | Medium | Execution | `T1053.005` | `08b47a3b-fe90-4c9e-97f0-aa7bae361db1` | 0 |
| [Scheduled tasks to execute binaries](scheduled-tasks-to-execute-binaries.md) | Medium | Execution | `T1053.005` | `707bf160-5d78-42cc-85d3-e4831f62357c` | 0 |
| [Script execution on Windows for credential manipulation](script-execution-on-windows-for-credential-manipulation.md) | Medium | Execution | `T1098.001`, `T1059.003`, `T1555`, `T1003` | `a566e405-e9db-475f-8447-7875fa127716` | 0 |
| [Suspicious Disk Image Files extracted via File Archiver from Email or Download directory](suspicious-disk-image-files-extracted-via-file-archiver-from-email-or-download-directory.md) | Medium | Execution | `T0865`, `T1204.002`, `T1059` | `ebdf49a9-52cb-43a5-8849-8110765f4fe1` | 0 |
| [Use of a malicious lambda layer in AWS account lambda function](use-of-a-malicious-lambda-layer-in-aws-account-lambda-function.md) | Low | Execution | `T1648`, `T1195.001` | `2d3b113e-c6ad-492f-a6cb-1590a8d1191d` | 0 |
| [Use Windows utilities to manipulate a local account or group](use-windows-utilities-to-manipulate-a-local-account-or-group.md) | Medium | Execution | `T1546`, `T1562.001`, `T1078.003`, `T1136.001`, `T1087.001`, `T1098.007` | `596d294a-9aa8-41b2-9507-5c9d605de6b4` | 0 |
| [Using a Windows command prompt for credential manipulation](using-a-windows-command-prompt-for-credential-manipulation.md) | Medium | Execution | `T1059.003`, `T1098.001` | `06523ed4-7881-4466-9ac5-f8417e972d13` | 0 |

### Credential Access

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Adversary in the Middle phishing sites to bypass MFA](adversary-in-the-middle-phishing-sites-to-bypass-mfa.md) | Medium | Credential Access | `T1566.002`, `T1557`, `T1539`, `T1556`, `T1078.004` | `66aafb61-9a46-4287-8b40-4785b42b77a3` | 0 |
| [Azure - KeyVault Dumping](azure-keyvault-dumping.md) | High | Credential Access | `T1555.005`, `T1078.004`, `T1098.001` | `09aec351-7dfb-4cde-8570-d3c7a36e1241` | 0 |
| [Azure - Service Principal Secret Reveal](azure-service-principal-secret-reveal.md) | High | Credential Access | `T1098.001`, `T1078.004`, `T1526` | `c4edae81-5790-4b9c-88b7-d11d6985b1a4` | 0 |
| [Azure - Steal Service Principal Certificate](azure-steal-service-principal-certificate.md) | High | Credential Access | `T1649`, `T1098.001`, `T1078.004` | `b6543cff-2e86-4fe6-afb7-6d3595188190` | 0 |
| [Azure - Valid Credentials](azure-valid-credentials.md) | High | Credential Access | `T1078.004`, `T1110`, `T1555` | `2743bf18-3b86-4721-bf3e-153dcda0b149` | 5 |
| [Consent phishing attack](consent-phishing-attack.md) | High | Credential Access | `T1566.002` | `518ff777-f10d-4201-9e54-2779c31c512e` | 0 |
| [CrackMapExec (CME) on endpoints or being downloaded](crackmapexec-cme-on-endpoints-or-being-downloaded.md) | High | Credential Access | `T1003.002`, `T1003.003`, `T1003.004`, `T1016`, `T1018`, `T1049`, `T1047`, `T1053.002`, `T1059.001`, `T1069.002`, `T1082`, `T1083`, `T1087.002`, `T1110.001`, `T1110.003`, `T1112`, `T1135`, `T1201`, `T1550.002` | `79357f02-6868-4bf5-9f21-1cfd6ab03056` | 0 |
| [Create a process with a token](create-a-process-with-a-token.md) | High | Credential Access | `T1134.002` | `54adba8e-e3f8-43e2-bcd5-7c3cd61112d9` | 0 |
| [Credential file download to compromised Windows endpoint](credential-file-download-to-compromised-windows-endpoint.md) | Medium | Credential Access | `T1552.001`, `T1555.004` | `94b7287b-ae84-4b89-8093-63898c7475c9` | 0 |
| [Credential manipulation on local Windows endpoint](credential-manipulation-on-local-windows-endpoint.md) | Medium | Credential Access | `T1098`, `T1098.001`, `T1552.001`, `T1003.001`, `T1003` | `ec8201d4-c135-406b-a3b5-4a070e80a2ee` | 0 |
| [FileFix technique abuses Windows Explorer to execute commands](filefix-technique-abuses-windows-explorer-to-execute-commands.md) | Medium | Credential Access | `T1555.003`, `T1204.004` | `59d2eb7f-63cd-4ac4-9608-e65663fea667` | 0 |
| [Ghost logins attempts](ghost-logins-attempts.md) | High | Credential Access | `T1556`, `T1078.003` | `6e988fa7-69c9-4aef-897c-a34fa5066dac` | 0 |
| [HackBrowserData browser data export](hackbrowserdata-browser-data-export.md) | High | Credential Access | `T1111` | `ba88c4a0-bf3b-46cb-b022-050ae22abce8` | 0 |
| [Lateral movement using Impacket framework](lateral-movement-using-impacket-framework.md) | High | Credential Access | `T1021`, `T1059.001`, `T1552.002` | `75415bc5-6615-487e-a69c-7a4ffc196996` | 0 |
| [Manipulation of credentials stored in LSASS](manipulation-of-credentials-stored-in-lsass.md) | Medium | Credential Access | `T1003.001`, `T1218.011`, `T1098`, `T1003` | `2d0beed6-6520-4114-be1f-24067628e93c` | 0 |
| [Manipulation of credentials stored in plain text files](manipulation-of-credentials-stored-in-plain-text-files.md) | Medium | Credential Access | `T1552`, `T1565`, `T1003`, `T1555.003`, `T1110.002`, `T1003.007` | `82dce94c-7b18-4cb9-bae0-56716b580418` | 0 |
| [MFA Bypass Techniques](mfa-bypass-techniques.md) | High | Credential Access | `T1111`, `T1621`, `T1566.001`, `T1566.002`, `T1566.004` | `4a807ac4-f764-41b1-ae6f-94239041d349` | 0 |
| [MFA fatigue](mfa-fatigue.md) | Medium | Credential Access | `T1111`, `T1621` | `56500aed-5dec-42a8-a275-f1392abac979` | 0 |
| [Mimikatz browser cookie extraction](mimikatz-browser-cookie-extraction.md) | High | Credential Access | `T1111` | `630f420b-b844-42f1-8be1-d367b3734024` | 0 |
| [Mimikatz execution on compromised endpoint](mimikatz-execution-on-compromised-endpoint.md) | Emergency | Credential Access | `T1134.005`, `T1098`, `T1547.005`, `T1555.003`, `T1555.004`, `T1003.001`, `T1003.002`, `T1003.004`, `T1003.006`, `T1207`, `T1558.001`, `T1558.002`, `T1552.004`, `T1550.002`, `T1550.003` | `7351e2ca-e198-427c-9cfa-202df36f6e2a` | 0 |
| [Named pipe creation using a predictable naming convention](named-pipe-creation-using-a-predictable-naming-convention.md) | Medium | Credential Access | `T1056.001` | `db749144-8044-4479-ab34-bff22251a1d7` | 0 |
| [Pass-the-cookie Attack](pass-the-cookie-attack.md) | High | Credential Access | `T1111` | `b0d6bf74-b204-4a48-9509-4499ed795771` | 0 |
| [Password hash cracking on Windows](password-hash-cracking-on-windows.md) | Medium | Credential Access | `T1110.002` | `35c76d6c-2ac7-486e-b0b7-b56f6b110bec` | 0 |
| [Password spraying attack](password-spraying-attack.md) | High | Credential Access | `T1110.003` | `cc546bbc-f71c-4538-934c-415d6adc293b` | 0 |
| [ProcDump cookie exfiltration](procdump-cookie-exfiltration.md) | High | Credential Access | `T1111` | `e8761933-3137-41f7-bf7a-2687cac68524` | 0 |
| [Resource Secret Reveal in Azure](resource-secret-reveal-in-azure.md) | High | Credential Access | `T1552`, `T1003`, `T1555` | `37381f28-ad9f-40c3-80f8-d8a82d6ce9a3` | 0 |
| [Retrieve browser cookie with Python](retrieve-browser-cookie-with-python.md) | High | Credential Access | `T1111` | `b5e8300c-6887-48c2-a18d-e3d910478fe8` | 0 |
| [Secrets stored in repository](secrets-stored-in-repository.md) | High | Credential Access | `T1213.003` | `ce7194f8-2398-4e79-b964-162ca5ee175b` | 0 |
| [Self-Service Password Reset (SSPR) abuse in Azure AD](self-service-password-reset-sspr-abuse-in-azure-ad.md) | Medium | Credential Access | `T1621` | `a1a17bd4-ec7e-4302-aedf-96ee7c436065` | 0 |
| [SIM-card swapping](sim-card-swapping.md) | Medium | Credential Access | `T1541` | `6a7a493a-511a-4c9d-aa9c-4427c832a322` | 0 |
| [SMB login brute force](smb-login-brute-force.md) | Medium | Credential Access | `T1110`, `T1110.001` | `fa4c66c6-a69b-4e16-84cb-7ad8c772af41` | 0 |
| [Usage of CrackMapExec module Masky on compromised endpoint](usage-of-crackmapexec-module-masky-on-compromised-endpoint.md) | High | Credential Access | `T1003` | `9d4658ad-d4d5-4f3c-990f-bb486edd47f4` | 0 |
| [Windows credential access attempt](windows-credential-access-attempt.md) | Medium | Credential Access | `T1003.002`, `T1110.003`, `T1557`, `T1550.002`, `T1110` | `d0522985-6001-4e25-a5ff-2dc87bf2fee8` | 0 |
| [Windows credential creation attempt](windows-credential-creation-attempt.md) | High | Credential Access | `T1078`, `T1552.001`, `T1003`, `T1078.003`, `T1136`, `T1550.004` | `09b9aee8-3849-4578-8243-17157d6d54e0` | 0 |
| [Windows credential dumping through Local Security Authority (LSA) Secrets](windows-credential-dumping-through-local-security-authority-lsa-secrets.md) | High | Credential Access | `T1003`, `T1003.004` | `444e014f-d830-4d0d-9c2e-1f76d80ba380` | 0 |
| [Windows explorer used to search for files with credentials](windows-explorer-used-to-search-for-files-with-credentials.md) | Medium | Credential Access | `T1003`, `T1552.001`, `T1005`, `T1552` | `78d80d14-7260-44b8-95e9-6cf3693b0024` | 0 |

### Lateral Movement

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Addition of credentials to OAuth applications and service principals](addition-of-credentials-to-oauth-applications-and-service-principals.md) | Emergency | Lateral Movement | `T1098.001` | `a8c7b250-a2d4-4a0d-82f8-23dc99c77d7b` | 0 |
| [Azure - Modify federation trust to accept externally signed tokens](azure-modify-federation-trust-to-accept-externally-signed-tokens.md) | Emergency | Lateral Movement | `T1484.002` | `9bb31c65-8abd-48fc-afe3-8aca76109737` | 0 |
| [Externally controlled Azure credentials added to an Enterprise app or its SPN](externally-controlled-azure-credentials-added-to-an-enterprise-app-or-its-spn.md) | Medium | Lateral Movement | `T1098.003` | `ca2751c7-8641-4fb0-a90b-30c5987015dc` | 0 |
| [Lateral movement via a compromised Teams account](lateral-movement-via-a-compromised-teams-account.md) | High | Lateral Movement | `T1210`, `T1534`, `T1570`, `T1563`, `T1550` | `cc9003f7-a9e3-4407-a1ca-d514af469787` | 0 |
| [Move laterally with SMB by abusing WMI](move-laterally-with-smb-by-abusing-wmi.md) | High | Lateral Movement | `T1570`, `T1047` | `f33a693b-04cd-476e-9067-9deab561e55a` | 0 |
| [Pass-the-hash on SMB network shares](pass-the-hash-on-smb-network-shares.md) | High | Lateral Movement | `T1003.001`, `T1550.002`, `T1021.002` | `5ea50181-1124-49aa-9d2c-c74103e86fd5` | 0 |

## Action on Objectives

### Collection

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Azure - Hijack Entra ID Applications](azure-hijack-entra-id-applications.md) | Severe | Collection | `T1114`, `T1114.002`, `T1098.001` | `78d5e363-14db-40c0-a1c4-4ba02a3e60d4` | 0 |
| [Azure - Storage blobs data collection](azure-storage-blobs-data-collection.md) | High | Collection | `T1530`, `T1119`, `T1078` | `c856d1b5-b351-49ad-b8f4-8ab9720ba510` | 0 |
| [Enumerate EC2 instance data using AWS metadata service](enumerate-ec2-instance-data-using-aws-metadata-service.md) | Medium | Collection | `T1119`, `T1552.005` | `e7f05c4e-ca96-45e5-9788-116f802e1f32` | 0 |
| [GSM interception](gsm-interception.md) | High | Collection | `T1638`, `T1040`, `T1589`, `T1190` | `5238718b-13c4-46d7-a84c-d29c77e5d801` | 0 |
| [Late access control enforcement via redirect body leakage](late-access-control-enforcement-via-redirect-body-leakage.md) | High | Collection | `T1190` | `0663c192-cdeb-49a2-994c-4cc8e98f764e` | 4 |
| [Listing passwords stored in registry](listing-passwords-stored-in-registry.md) | High | Collection | `T1552.002` | `0834302b-90d3-45ec-95d1-3e41ec14f7c6` | 0 |
| [Perform Microsoft Entra ID connectors MITM attack](perform-microsoft-entra-id-connectors-mitm-attack.md) | High | Collection | `T1557` | `f18be76e-f2b3-410a-80c5-d67e7b8e7b03` | 0 |
| [Rogue access point](rogue-access-point.md) | High | Collection | `T0860`, `T1422.002`, `T1638`, `T1557.004` | `bdb9fd43-a9f9-4026-84a5-0b52d3b0243b` | 0 |

### Exfiltration

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Apple WebKit exploited for arbitrary code execution](apple-webkit-exploited-for-arbitrary-code-execution.md) | Medium | Exfiltration | `T1588.006`, `T1588.005` | `f8876b38-ed54-495f-bd40-758211b9d6ee` | 0 |
| [C2 beaconing on specific time intervals](c2-beaconing-on-specific-time-intervals.md) | Medium | Exfiltration | `T1205`, `T1029` | `7b122bb4-fc13-438b-a052-4388c501ec59` | 0 |
| [Cloning private repositories](cloning-private-repositories.md) | Medium | Exfiltration | `T1567.001` | `4ac2b666-736a-42c5-9548-50393ea6bc46` | 0 |
| [DNS over HTTPS tunneling exfiltrates data or communicates to C&C server](dns-over-https-tunneling-exfiltrates-data-or-communicates-to-c-c-server.md) | Medium | Exfiltration | `T1572`, `T1036`, `T1041`, `T1190`, `T1566` | `901dd804-00cc-4034-85aa-3d10e257c16c` | 0 |

### Impact

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [AWS Compute instance deployed in unusual region](aws-compute-instance-deployed-in-unusual-region.md) | Medium | Impact | `T1496` | `1040ebd2-4659-4844-9238-95fa69a7e63c` | 0 |
| [Azure - Backup Delete](azure-backup-delete.md) | High | Impact | `T1485`, `T1485.001`, `T1561` | `2c6058fb-21db-47fe-99bc-a07cb70c53e4` | 0 |
| [Azure - File Share Mounting](azure-file-share-mounting.md) | High | Impact | `T1039`, `T1530`, `T1021.007` | `d24fcc84-0e1e-41e1-8d0e-6ee9f8c6a068` | 0 |
| [Azure - SAS URI Generation](azure-sas-uri-generation.md) | High | Impact | `T1537`, `T1078.004`, `T1098.001` | `9edfeee4-63ee-49cc-ab7f-43a7e602ab58` | 0 |
| [Azure - Soft-Delete Recovery](azure-soft-delete-recovery.md) | High | Impact | `T1530`, `T1490`, `T1485` | `4805a7a1-807c-4869-aefe-3047823f64b5` | 0 |
| [Azure - Storage Account Replication](azure-storage-account-replication.md) | High | Impact | `T1567.002`, `T1078.004`, `T1530` | `942ed69c-700a-469a-9591-07b87815a909` | 0 |
| [Non-Approved container image deployed to run cryptominer](non-approved-container-image-deployed-to-run-cryptominer.md) | High | Impact | `T1610`, `T1525`, `T1496` | `eca91e9a-616f-4439-ac03-5d0ecc2266df` | 0 |
| [Protocol based DDoS attack](protocol-based-ddos-attack.md) | Emergency | Impact | `T1498.001` | `bc5aed0c-a2d1-4406-9a47-0721f3753a3b` | 0 |
| [Volumetric Distributed denial of service (DDoS) attack](volumetric-distributed-denial-of-service-ddos-attack.md) | Emergency | Impact | `T1498` | `78e05130-58a9-49cd-9039-3d7f9ac0bcb5` | 0 |

### Objectives

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [Mobile malware attacks targeting iOS](mobile-malware-attacks-targeting-ios.md) | High | Objectives | `T1404`, `T1638`, `T1212`, `T1663`, `T1655`, `T1456`, `T1417` | `ef4ba2bf-dfcb-4b70-8f45-7625baeb96d0` | 0 |

## No kill-chain phase

| Name | Criticality | Kill chain | ATT&CK | UUID | Related |
| --- | --- | --- | --- | --- | --- |
| [ADFS abuse](adfs-abuse.md) | High | - | `T1556`, `T1133`, `T1606.002` | `19a7a12e-1c7a-4885-9359-56abd63c85c9` | 0 |
| [AppLocker bypass using writable folders](applocker-bypass-using-writable-folders.md) | High | - | `T1218` | `ff8c52ac-77d0-4bee-9f6d-e40fc6e0da63` | 0 |
| [Authentication bypass vulnerability in Ivanti EPMM](authentication-bypass-vulnerability-in-ivanti-epmm.md) | Medium | - | `T1190`, `T1068` | `b2ce7db4-253f-4286-9b38-a1a7b60af49e` | 0 |
| [Automation accounts JWT extraction](automation-accounts-jwt-extraction.md) | High | - | `T1134`, `T1528`, `T1550.001`, `T1190` | `841e2a63-c95f-43f8-aef0-7ab96456445a` | 0 |
| [Azure - Storage account reconnaissance](azure-storage-account-reconnaissance.md) | High | - | `T1530`, `T1078.004` | `53f4e2f0-7d11-4629-bb26-905993a589db` | 0 |
| [Collecting sensitive information via custom script extensions](collecting-sensitive-information-via-custom-script-extensions.md) | High | - | `T1059`, `T1651`, `T1119` | `b954303c-0ad0-4dc0-b5ca-492c3de9cd53` | 0 |
| [Legitimate software dependency injected with malicious code](legitimate-software-dependency-injected-with-malicious-code.md) | High | - | `T1195.002`, `T1195.001`, `T1204`, `T1218`, `T1499`, `T1559.002`, `T1036` | `b6887f4b-eeae-462c-a2ac-7454efb5eabc` | 0 |
| [Malicious profile installed on mobile device](malicious-profile-installed-on-mobile-device.md) | High | - | `T1456`, `T1624`, `T1631.001`, `T1407`, `T1417` | `b8740296-9d34-453b-8127-b5d8659a6138` | 0 |
| [MS 365 admin compromised account](ms-365-admin-compromised-account.md) | High | - | `T1078`, `T1566` | `20bd3620-b13b-4895-b291-b1a26bd9aef3` | 0 |
| [OneDrive API abuse to exfiltrate sensitive data](onedrive-api-abuse-to-exfiltrate-sensitive-data.md) | High | - | `T1190`, `T1534` | `10663f4a-6432-4c8f-bd3a-eaa599bb474e` | 0 |
| [Pass the Primary Refresh Token (PRT)](pass-the-primary-refresh-token-prt.md) | High | - | `T1134`, `T1539`, `T1550.004` | `b1b6d2d7-0832-46fc-a3e5-6e6411179c45` | 0 |
| [Supply chain compromise via software update mechanism](supply-chain-compromise-via-software-update-mechanism.md) | Emergency | - | `T1195.002`, `T1195`, `T1199`, `T1078`, `T1218.011`, `T1027`, `T1140`, `T1071`, `T1071.001`, `T1095`, `T1571`, `T1573`, `T1070`, `T1070.004`, `T1070.006`, `T1562.001`, `T1562`, `T1036.005`, `T1036` | `7290ceff-561d-49e2-b5a4-c4cfd29c09f7` | 0 |
| [Typosquatting domain attack for disinformation](typosquatting-domain-attack-for-disinformation.md) | Medium | - | `T1583.001` | `db3cae2f-3e6b-4aed-b346-43686bbb382e` | 0 |
| [WhisperGate wiper](whispergate-wiper.md) | High | - | `T1485`, `T1561.001`, `T1561.002`, `T1562.001`, `T1036`, `T1134.002` | `68ab86f6-378d-4371-ad01-6209fb95d57d` | 0 |

<!-- Generated by opentide (opentide generate docs). Edit the object's YAML instead: this page is rewritten on every run. -->
