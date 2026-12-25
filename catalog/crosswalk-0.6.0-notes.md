# Crosswalk 0.6.0 — mapping notes

22 new controls, the tier-1 settings controls from the coverage audit. Each takes requirements the audit planned for it whose substance its settings cover, and each is tested by one deterministic check reading the system's security settings record (`evidence/security-settings.json`) against `catalog/settings.json`. A setting the catalog gives proof_by, proven by a committed infrastructure resource whose own attribute is the recorded value, is decided by the check; any other setting, set elsewhere (a console, an identity provider, a hosting panel), rests on the word of the named role who checked it, which the judgment check `chk-security-settings-attested` carries, so every one of these controls is `mixed`. The settings' limits are Baseline's floors. SP 800-53 and SP 800-171 leave most of them organization-defined, so a stricter value set by an authorization or framework the system answers to takes precedence.

Requirements the audit planned for these controls but which a setting cannot honestly answer stay planned: ISO 27001 A.5.33 (protection of records) is planned for a records control (BL-MP-01), HIPAA 164.316(b)(2)(i) (six-year documentation retention) for BL-PL-02, and SP 800-53 IA-12 (identity proofing) as a judgment extension of BL-IA-05.

Two requirements are mapped by more than one control, because the settings that answer part of them sit with a different control: SP 800-171 03.05.07 (password management) by BL-IA-02 and BL-IA-04, and 03.05.01 (identification and authentication, including re-authentication) by BL-IA-03 and BL-IA-04. Where a setting is set in several places, the record carries the weakest value. The floors that differ from common authorizations are said where they are set: lockout rests on NIST SP 800-63B-4 (FedRAMP asks for 3 attempts), and the password floor is 8 where a second factor is always required and 15 where a password can be the only factor.

## BL-AU-03 — Security logs are kept long enough, protected from change and correctly timed

Logs survive long enough to investigate what happened, cannot be quietly read, altered or deleted, carry correct times, and do not run out of room.

Settings:

- `logs.retention_days` (at least 365; applies to every system; serves 800-53 AU-11): How many days security logs are kept before they may be deleted (0 means kept indefinitely). Where it is set in several places, record the weakest value among them.
- `logs.capacity` (one of `provider-managed`, `monitored-with-alerts`; applies to every system; serves 800-53 AU-4): How log storage is kept from running out: the provider manages it, or storage is monitored and alerts before it fills.
- `logs.protection` (one of `write-once`, `append-only`, `provider-held-read-only`, `separate-account-restricted`; applies to every system; serves 800-53 AU-9, 800-171 03.03.08): How logs are protected from being changed or deleted.
- `logs.access_restricted` (must be true; applies to every system; serves 800-53 AU-9, 800-171 03.03.08): Reading the logs, and managing logging itself (turning it off, changing what is kept), is limited to a named few privileged people.
- `logs.tamper_alerting` (must be true; applies to every system; serves 800-53 AU-9): Someone is alerted when logs or logging are accessed, changed, deleted or turned off without authorization.
- `logs.time_source` (one of `ntp-synchronized`, `provider-synchronized`; applies to every system; serves ISO 27001 A.8.17): Where the clocks that time logs are synchronized from (NTP, or the provider's synchronized clock).
- `logs.timestamps_utc_or_offset` (must be true; applies to every system; serves 800-53 AU-8, 800-171 03.03.07): Log time stamps are in UTC or carry their offset from UTC, to at least the second.

| Framework | Requirement |
|---|---|
| 800-53 | AU-4 Audit Log Storage Capacity |
| 800-53 | AU-8 Time Stamps |
| 800-53 | AU-9 Protection of Audit Information |
| 800-53 | AU-11 Audit Record Retention |
| 800-171 | 03.03.07 Time Stamps |
| 800-171 | 03.03.08 Protection of Audit Information |
| ISO 27001 | A.8.17 Clock synchronization |

## BL-SC-03 — No administrative interface is open to the internet, and workloads are isolated

Inbound traffic is denied unless allowed, administration is reachable only through an authenticated route, administration is separate from what users reach, and the system is isolated from other workloads.

Settings:

- `network.admin_not_public` (must be true; applies to every system; serves 800-53 SC-7, 800-171 03.13.01, ISO 27001 A.8.20): No administrative interface the organization exposes (SSH, RDP, FTP or FTPS, database, hosting-panel or management ports on its own servers or hosting account) accepts connections from the whole internet; administration goes through a VPN, an allow-list, or a sign-in page the provider itself operates with multi-factor authentication. A hosting panel or FTP(S) login open to everyone counts as public administration.
- `network.deny_by_default` (must be true; applies to every system; serves 800-171 03.13.06, 800-53 SC-7, ISO 27001 A.8.20): Inbound traffic is denied unless a rule allows it.
- `network.outbound_restricted` (must be true; applies to every system; serves 800-171 03.13.06): Outbound traffic from the system's servers, containers or functions is denied unless a rule allows it, or the provider restricts it; where egress cannot be controlled, record a deviation.
- `network.boundary_monitored` (must be true; applies to every system; serves 800-53 SC-7, 800-171 03.13.01, ISO 27001 A.8.20): Traffic at the system's external boundary and at its key internal interfaces is logged and watched (firewall, flow or web application firewall logs, or the provider's equivalent).
- `network.public_separated` (must be true; applies to systems where `web.endpoint` holds; serves 800-53 SC-7, 800-171 03.13.01): What the public reaches runs apart from internal components (its own subnet, account or service), and is reached only through managed interfaces.
- `network.segregated` (one of `separate-networks`, `separate-accounts`; applies to every system; serves ISO 27001 A.8.22): How production is kept apart from development, test and administration, beyond the provider's separation of customers.
- `network.admin_separated` (must be true; applies to systems where any of `web.endpoint`, `auth.users` hold; serves 800-53 SC-2): Administration is separate from what users reach: a different interface, host or path, not reachable through the user-facing service.
- `network.residual_info_protected` (must be true; applies to every system; serves 800-53 SC-4, 800-171 03.13.04): Information left in shared resources (memory, disks, caches) cannot reach the next user or tenant: the provider clears them, or the resources are not shared.
- `network.process_isolation` (one of `separate-vms`, `containers`, `provider-isolated`; applies to every system; serves 800-53 SC-39): How the system's processes are kept apart from each other and from other workloads.
- `network.services_secured` (must be true; applies to every system; serves ISO 27001 A.8.21): The security mechanisms and service levels of the network services the system relies on (hosting, DNS, CDN, the organization's own network) are identified, written into agreements where provided by others, and their provision is monitored.
- `network.clearinghouse_isolated` (one of `isolated-by-written-policies-and-procedures`, `standalone-clearinghouse`; applies to systems where all of `data.ephi`, `hipaa.clearinghouse` hold; serves HIPAA 164.308(a)(4)(ii)(A)): Where a health care clearinghouse is part of a larger organization, written policies and procedures keep it and its electronic protected health information apart so the rest of the organization cannot reach that information; a clearinghouse that is not part of a larger organization says so.

| Framework | Requirement |
|---|---|
| 800-53 | SC-2 Separation of System and User Functionality |
| 800-53 | SC-4 Information in Shared System Resources |
| 800-53 | SC-7 Boundary Protection |
| 800-53 | SC-39 Process Isolation |
| 800-171 | 03.13.01 Boundary Protection |
| 800-171 | 03.13.04 Information in Shared System Resources |
| 800-171 | 03.13.06 Network Communications – Deny by Default – Allow by Exception |
| ISO 27001 | A.8.20 Networks security |
| ISO 27001 | A.8.21 Security of network services |
| ISO 27001 | A.8.22 Segregation of networks |
| HIPAA | 164.308(a)(4)(ii)(A) Isolating health care clearinghouse functions |

## BL-AC-06 — Idle devices lock, idle sessions end, and sign-in shows a notice of authorized use

An unattended computer or session cannot be picked up by someone else, and people are told before signing in that the system is for authorized use and may be monitored.

Settings:

- `session.device_lock_minutes` (at most 15; applies to systems where `endpoints.devices` holds; serves 800-53 AC-11, 800-171 03.01.10): Minutes of inactivity after which the computers and phones used to reach the system or its data lock, hiding what was on the screen. Where it is set in several places, record the weakest value among them.
- `session.idle_timeout_minutes` (at most 60; applies to systems where `auth.users` holds; serves 800-53 AC-12, 800-171 03.01.11, HIPAA 164.312(a)(2)(iii)): Minutes of inactivity after which a user's signed-in session to the system ends. Where it is set in several places, record the weakest value among them.
- `session.admin_idle_timeout_minutes` (at most 15; applies to every system; serves 800-53 AC-12, 800-171 03.01.11, HIPAA 164.312(a)(2)(iii)): Minutes of inactivity after which a signed-in administrative session (the cloud console, code host or hosting panel) ends. Where it is set in several places, record the weakest value among them.
- `session.network_disconnect_minutes` (at most 15; applies to every system; serves 800-53 SC-10, 800-171 03.13.09): Minutes of inactivity after which an administrative network connection (SSH, a VPN, a remote desktop) is dropped. Where it is set in several places, record the weakest value among them.
- `session.use_notice_shown` (must be true; applies to systems where any of `endpoints.devices`, `auth.users` hold; serves 800-53 AC-8, 800-171 03.01.09): Before people sign in to an interface the organization operates (its own application, its servers' SSH or remote desktop, its devices), a notice says the system is for authorized use only, that unauthorized use is prohibited and subject to penalties, and that use means consent to monitoring and recording, with the privacy and legal terms that apply; it stays until they acknowledge it where the system is not public. Sign-in pages a provider operates are the provider's and are not counted.

| Framework | Requirement |
|---|---|
| 800-53 | AC-8 System Use Notification |
| 800-53 | AC-11 Device Lock |
| 800-53 | AC-12 Session Termination |
| 800-53 | SC-10 Network Disconnect |
| 800-171 | 03.01.09 System Use Notification |
| 800-171 | 03.01.10 Device Lock |
| 800-171 | 03.01.11 Session Termination |
| 800-171 | 03.13.09 Network Disconnect |
| HIPAA | 164.312(a)(2)(iii) Automatic logoff |

## BL-IA-03 — Sign-in resists guessing and replay, and failed sign-ins are watched

Guessing passwords is slowed or stopped, a captured sign-in cannot be replayed, sign-in screens give nothing away, sensitive actions ask for sign-in again, and failed sign-ins are watched.

Settings:

- `auth.lockout_attempts` (at most 10; applies to every system; serves 800-53 AC-7, 800-171 03.01.08): The most failed sign-in attempts allowed in any 15-minute period before the account is locked or further attempts are delayed; the count does not reset sooner. The floor of 10 rests on NIST SP 800-63B-4's throttling guidance; FedRAMP and many authorizations ask for 3. Where it is set in several places, record the weakest value among them.
- `auth.lockout_action` (one of `locked-15-minutes-or-more`, `locked-until-released`, `delayed-so-the-limit-holds-per-15-minutes`; applies to every system; serves 800-53 AC-7, 800-171 03.01.08): What happens when the limit is reached.
- `auth.failed_logins_monitored` (must be true; applies to every system; serves HIPAA 164.308(a)(5)(ii)(C)): Failed sign-ins are recorded, a written procedure says who watches them and how unusual patterns are reported, and it is followed. (HIPAA marks this specification addressable.)
- `auth.feedback_obscured` (must be true; applies to every system; serves 800-53 IA-6, 800-171 03.05.11): Sign-in screens hide what is typed in the password field and do not say which part of a failed sign-in was wrong.
- `auth.reauthentication` (must be true; applies to every system; serves 800-53 IA-11, 800-171 03.05.01): People must sign in again for sensitive actions (changing security settings, deleting, granting access) and after a session ends.
- `auth.replay_resistant` (must be true; applies to every system; serves 800-171 03.05.04): Sign-in cannot be replayed: every account that signs in to the system, administrative or not, uses a one-time code, push approval, security key or passkey, so a captured sign-in cannot be used again.

| Framework | Requirement |
|---|---|
| 800-53 | AC-7 Unsuccessful Logon Attempts |
| 800-53 | IA-6 Authentication Feedback |
| 800-53 | IA-11 Re-authentication |
| 800-171 | 03.01.08 Unsuccessful Logon Attempts |
| 800-171 | 03.05.01 User Identification and Authentication |
| 800-171 | 03.05.04 Replay-Resistant Authentication |
| 800-171 | 03.05.11 Authentication Feedback |
| HIPAA | 164.308(a)(5)(ii)(C) Log-in monitoring |

## BL-IA-04 — Every person has their own account, and authenticators are managed

Actions can be traced to one person: no shared accounts, unused accounts disabled, devices identified before they reach administration, and passwords and keys strong, changed from defaults and replaced when compromised.

Settings:

- `ids.unique_per_person` (must be true; applies to every system; serves 800-53 IA-4, 800-171 03.05.01, 800-171 03.05.05, HIPAA 164.312(a)(2)(i)): Every person who reaches the system has their own account; none are shared, and actions taken by tools on someone's behalf are traceable to that person.
- `ids.assignment_authorized` (must be true; applies to every system; serves 800-53 IA-4, 800-171 03.05.05): An account or identifier is created only when someone authorized approves it.
- `ids.reuse_prevented` (must be true; applies to every system; serves 800-53 IA-4, 800-171 03.05.05): An identifier that has been retired is not given to someone else for at least two years.
- `ids.inactive_disabled_days` (at most 90; applies to every system; serves 800-53 AC-2(3) (informational; BL-AC-01 is the account-management control), 800-171 03.01.01 (informational; BL-AC-01 maps it)): Days without use after which an account is disabled. (This serves account management, 800-53 AC-2(3) and 800-171 03.01.01, which BL-AC-01 maps; it is recorded here with the other account settings.) Where it is set in several places, record the weakest value among them.
- `ids.devices_authenticated` (must be true; applies to systems where any of `endpoints.devices`, `hardware.org_managed` hold; serves 800-53 IA-3, 800-171 03.05.02): Devices are identified and authenticated before they connect to the system's administration: device certificates, managed-device enrollment, or network access control. A person's own SSH key or an email confirmation identifies the person, not the device.
- `ids.password_min_length` (at least 8; applies to every system; serves 800-171 03.05.07): The shortest password accepted where passwords are used together with a second factor (0 if no passwords are used: passkeys, keys or single sign-on only). NIST SP 800-63B-4 asks for at least 8 here. Where it is set in several places, record the weakest value among them.
- `ids.single_factor_password_min_length` (at least 15; applies to every system; serves 800-171 03.05.07): The shortest password accepted for any account that can sign in with a password alone (0 if none can: every password is paired with a second factor). NIST SP 800-63B-4 asks for at least 15 here. Where it is set in several places, record the weakest value among them.
- `ids.breached_passwords_blocked` (must be true; applies to every system; serves 800-171 03.05.07): Passwords known to be compromised, common or expected are refused when set.
- `ids.default_credentials_changed` (must be true; applies to every system; serves 800-171 03.05.12): Default and initial passwords and keys are changed before use.
- `ids.authenticators_protected` (must be true; applies to every system; serves 800-171 03.05.12, 800-171 03.05.07): Authenticators are kept safe: passwords sent only over protected channels and stored only salted and hashed by the system, and by people in a password manager; keys held in protected stores.
- `ids.authenticators_revoked` (must be true; applies to every system; serves 800-171 03.05.12, 800-171 03.05.07): Authenticators are issued with verified initial content, changed when compromise is suspected (a new password is required) and at the refresh points the organization sets, and a lost, stolen or compromised one is revoked and replaced; a person's identity is confirmed before one is issued or reset.

| Framework | Requirement |
|---|---|
| 800-53 | IA-3 Device Identification and Authentication |
| 800-53 | IA-4 Identifier Management |
| 800-171 | 03.05.01 User Identification and Authentication |
| 800-171 | 03.05.02 Device Identification and Authentication |
| 800-171 | 03.05.05 Identifier Management |
| 800-171 | 03.05.07 Password Management |
| 800-171 | 03.05.12 Authenticator Management |
| HIPAA | 164.312(a)(2)(i) Unique user identification |

## BL-AC-07 — Remote access is authorized, encrypted, routed through managed points and monitored

Every way into the system from outside is approved, protected in transit, funnelled through a few managed entry points, logged, and limited in what it can do; remote maintenance and remote working follow the same rules.

Settings:

- `remote.methods_authorized` (must be true; applies to every system; serves 800-53 AC-17, 800-171 03.01.12): Each way in from outside (SSH, the provider's console, a VPN, remote desktop, an API) is authorized before use, with its usage rules written down.
- `remote.encrypted` (must be true; applies to every system; serves 800-53 AC-17, 800-171 03.01.12): Remote sessions are encrypted end to end with current protocols (SSH, TLS 1.2 or later, an IPsec or WireGuard VPN).
- `remote.managed_access_points` (must be true; applies to every system; serves 800-53 AC-17, 800-171 03.01.12): Remote access goes through a small number of managed entry points (a bastion host, a VPN, the provider's console) rather than straight to each machine.
- `remote.sessions_logged` (must be true; applies to every system; serves 800-53 AC-17, 800-171 03.01.12): Remote sessions are logged and the logs watched, so an unexpected session is noticed.
- `remote.privileged_commands_authorized` (must be true; applies to every system; serves 800-53 AC-17, 800-171 03.01.12): Privileged commands over remote access are allowed only for named roles with a stated need, and are recorded.
- `remote.maintenance_controlled` (must be true; applies to every system; serves 800-53 MA-4, 800-171 03.07.05): Remote maintenance and diagnostics (by staff or vendors, including administration through a provider's console) are approved beforehand, use only tools that policy allows and the security plan lists, use multi-factor, replay-resistant authentication, are logged, and are ended when the work is done.
- `remote.working_rules` (must be true; applies to systems where `people.remote_work` holds; serves ISO 27001 A.6.7): Security measures for working away from the organization's premises (devices, networks, screens, storage) are written, given to the people who work that way, and followed.

| Framework | Requirement |
|---|---|
| 800-53 | AC-17 Remote Access |
| 800-53 | MA-4 Nonlocal Maintenance |
| 800-171 | 03.01.12 Remote Access |
| 800-171 | 03.07.05 Nonlocal Maintenance |
| ISO 27001 | A.6.7 Remote working |

## BL-AC-05 — Privileged accounts and functions are limited to the people who need them

Administrative power is held by few named people, used only through separate accounts for administrative work, recorded when used, and out of reach of everyone else, including utilities that can override controls.

Settings:

- `priv.limited_to_named_roles` (must be true; applies to every system; serves 800-171 03.01.06): Privileged accounts exist only for named people in defined roles, and the list is reviewed.
- `priv.separate_daily_accounts` (must be true; applies to every system; serves 800-171 03.01.06): People with privileged accounts use a separate, non-privileged account for everything else (email, browsing, ordinary work).
- `priv.functions_restricted` (must be true; applies to every system; serves 800-171 03.01.07): Privileged functions (changing security settings, managing accounts, reading logs) are restricted to defined roles.
- `priv.non_privileged_prevented` (must be true; applies to every system; serves 800-171 03.01.07): Accounts without privilege cannot run privileged functions, including by turning off or getting around security protections.
- `priv.functions_logged` (must be true; applies to every system; serves 800-171 03.01.07): Every use of a privileged function is logged.
- `priv.utilities_restricted` (must be true; applies to every system; serves ISO 27001 A.8.18): Utility programs that can override system or application controls are limited to named people and their use is recorded.

| Framework | Requirement |
|---|---|
| 800-171 | 03.01.06 Least Privilege – Privileged Accounts |
| 800-171 | 03.01.07 Least Privilege – Privileged Functions |
| ISO 27001 | A.8.18 Use of privileged utility programs |

## BL-SI-02 — Malicious code is detected and stopped where it can enter

Where malicious code could get in (devices, servers, uploads, email), something looks for it, keeps itself up to date, scans continuously and on a schedule, and blocks or quarantines what it finds and tells someone.

Settings:

- `malware.entry_points_covered` (must be true; applies to every system; serves 800-53 SI-3, 800-171 03.14.02, ISO 27001 A.8.7): Every place malicious code can enter or leave (devices, servers or workloads, uploads, email) has named scanning: an endpoint or workload agent, a scanner on uploads or storage, or mail-gateway scanning. A provider feature counts only where it scans the system's own files.
- `malware.updated_automatically` (must be true; applies to every system; serves 800-53 SI-3, 800-171 03.14.02, ISO 27001 A.8.7): Malicious-code protection updates itself automatically when new releases are available.
- `malware.scanning` (must be true; applies to every system; serves 800-53 SI-3, 800-171 03.14.02, ISO 27001 A.8.7): Files from outside sources are scanned as they arrive or are opened, and the systems are also scanned on a schedule.
- `malware.detections_handled` (must be true; applies to every system; serves 800-53 SI-3, 800-171 03.14.02, ISO 27001 A.8.7): What is detected is blocked or quarantined, an alert reaches a named role, and false positives are handled so protection is not switched off.
- `malware.awareness` (must be true; applies to every system; serves ISO 27001 A.8.7): The people who use the system are told how malicious code arrives and what to do if they suspect it.

| Framework | Requirement |
|---|---|
| 800-53 | SI-3 Malicious Code Protection |
| 800-171 | 03.14.02 Malicious Code Protection |
| ISO 27001 | A.8.7 Protection against malware |

## BL-SA-03 — Components are still supported by their makers

Operating systems, runtimes, frameworks, databases and firmware still receive security fixes from their makers, end-of-support dates are tracked, and anything past them is replaced or covered by named alternative support.

Settings:

- `components.supported` (must be true; applies to every system; serves 800-53 SA-22, 800-171 03.16.02): Every component (operating system, language runtime, framework, database, device firmware) still gets security fixes from its maker, or alternative support is named for it with a written justification.
- `components.end_of_support_tracked` (must be true; applies to every system; serves 800-53 SA-22, 800-171 03.16.02): End-of-support dates for the components are recorded, and replacement is planned before they are reached.

| Framework | Requirement |
|---|---|
| 800-53 | SA-22 Unsupported System Components |
| 800-171 | 03.16.02 Unsupported System Components |

## BL-SC-06 — Certificates and DNS are trustworthy

Certificates come from approved issuers and are renewed before they expire; the system's own DNS names are signed, the resolvers it uses check those signatures, and its name service has no single point of failure.

Settings:

- `certs.approved_issuer` (must be true; applies to systems where any of `web.endpoint`, `auth.users`, `hosting.provider` hold; serves 800-53 SC-17): Certificates are obtained from an approved certificate authority, or issued under the organization's certificate policy.
- `certs.expiry_monitored` (must be true; applies to systems where any of `web.endpoint`, `auth.users`, `hosting.provider` hold; serves 800-53 SC-17): Certificate expiry is monitored, and renewal happens before expiry (automatically or with an alert well ahead).
- `certs.trust_stores_approved` (must be true; applies to every system; serves 800-53 SC-17): Trust stores the organization manages (custom CA bundles, pinned roots, internal certificate authorities) contain only approved trust anchors.
- `dns.signed` (must be true; applies to systems where `web.endpoint` holds; serves 800-53 SC-20): The system's own DNS zone is signed with DNSSEC, so answers about its names can be checked for origin and integrity.
- `dns.resolvers_validate` (must be true; applies to every system; serves 800-53 SC-21): The DNS resolvers the system relies on validate DNSSEC signatures on the answers they receive.
- `dns.redundant` (must be true; applies to systems where `web.endpoint` holds; serves 800-53 SC-22): The system's names are served by at least two authoritative name servers in separate networks or locations, with internal and external name service kept apart.

| Framework | Requirement |
|---|---|
| 800-53 | SC-17 Public Key Infrastructure Certificates |
| 800-53 | SC-20 Secure Name/Address Resolution Service (Authoritative Source) |
| 800-53 | SC-21 Secure Name/Address Resolution Service (Recursive or Caching Resolver) |
| 800-53 | SC-22 Architecture and Provisioning for Name/Address Resolution Service |

## BL-SC-08 — Development, test and production are kept apart

Production runs separately from development and test, and changes reach it only through the agreed release path.

Settings:

- `env.production_separated` (must be true; applies to every system; serves ISO 27001 A.8.31): Production is separated from development and test (separate accounts, projects or hosts), and development and test environments are themselves secured.
- `env.production_changes_controlled` (must be true; applies to every system; serves ISO 27001 A.8.31): Changes reach production only through the agreed release path; nobody develops or tests directly in production.
- `env.tools_kept_out` (must be true; applies to every system; serves ISO 27001 A.8.31): Development tools (compilers, editors, debuggers) are not reachable from production unless needed there.

| Framework | Requirement |
|---|---|
| ISO 27001 | A.8.31 Separation of development, test and production environments |

## BL-SC-07 — Sensitive data is masked where it need not be seen, and test data is protected

People and tools see only as much personal or confidential data as their work needs, and data used for testing is chosen, protected and removed with the same care as production data.

Settings:

- `data.masked` (must be true; applies to systems where any of `data.store`, `data.personal`, `data.confidential`, `data.ephi` hold; serves ISO 27001 A.8.11): Personal and confidential data is masked, pseudonymised or hidden from people and tools that do not need to see it, as the access policy says.
- `data.test_data_protected` (must be true; applies to systems where any of `code.present`, `development.outsourced` hold; serves ISO 27001 A.8.33): Test data is chosen for the purpose; production data copied into testing is approved first, protected as in production, logged, and deleted when testing ends.

| Framework | Requirement |
|---|---|
| ISO 27001 | A.8.11 Data masking |
| ISO 27001 | A.8.33 Test information |

## BL-SI-04 — Email the organization runs, or has hosted in its domain, is filtered for spam

Mail the organization runs or has hosted in its domain is filtered for spam where it enters and leaves, and the filters keep themselves current.

Settings:

- `email.spam_filtered` (must be true; applies to systems where `email.org_operated` holds; serves 800-53 SI-8): Spam is filtered where mail enters and leaves the organization's mail systems.
- `email.filters_updated` (must be true; applies to systems where `email.org_operated` holds; serves 800-53 SI-8): The spam filters update themselves automatically.

| Framework | Requirement |
|---|---|
| 800-53 | SI-8 Spam Protection |

## BL-CP-03 — Backups and processing can continue somewhere else

Backups sit somewhere a single event cannot also reach, protected as well as the original, and the system can be brought up again elsewhere within its recovery time, with enough redundancy to meet its availability commitments.

Settings:

- `backup.alternate_storage` (must be true; applies to every system; serves 800-53 CP-6): Backups are kept in a separate place (another region or provider) far enough from the primary that one event does not take both, under an agreement that lets them be retrieved.
- `backup.alternate_storage_protected` (must be true; applies to every system; serves 800-53 CP-6): The alternate storage has protections equal to the primary's.
- `processing.alternate` (one of `standby-site-in-another-region`, `active-in-several-regions`, `rebuilt-in-another-region-in-a-tested-rehearsal`; applies to every system; serves 800-53 CP-7): Where the system can run if its primary site is lost, far enough away that one event does not take both.
- `processing.recovery_time_hours` (at least 0; applies to every system; serves 800-53 CP-7): The recovery time objective as the contingency plan states it: the hours within which operations must resume at the alternate site (0 where operations continue without interruption), with resumption shown to fit it. Baseline sets no floor; where plans differ, record the longest.
- `processing.alternate_controls_equivalent` (must be true; applies to every system; serves 800-53 CP-7): The alternate processing site has the equipment, supplies or contracts needed to resume, and security controls equal to the primary's.
- `processing.redundancy_sufficient` (must be true; applies to every system; serves ISO 27001 A.8.14): The system's processing has enough redundancy to meet its availability requirements, and failover is tested.

| Framework | Requirement |
|---|---|
| 800-53 | CP-6 Alternate Storage Site |
| 800-53 | CP-7 Alternate Processing Site |
| ISO 27001 | A.8.14 Redundancy of information processing facilities |

## BL-SC-05 — The system withstands floods of traffic and does not run out of capacity

Floods of traffic are absorbed or limited before they take the system down, resource use is watched, and capacity is planned ahead of need.

Settings:

- `dos.protection` (one of `provider-edge-protection`, `cdn-or-waf`, `rate-limiting-and-autoscaling`; applies to every system; serves 800-53 SC-5): What protects the system from denial-of-service floods.
- `capacity.monitored` (must be true; applies to every system; serves ISO 27001 A.8.6): Use of processing, storage and network is monitored, with alerts before it runs out.
- `capacity.planned` (must be true; applies to every system; serves ISO 27001 A.8.6): Future capacity needs are projected from use and plans, and met before they are reached.

| Framework | Requirement |
|---|---|
| 800-53 | SC-5 Denial-of-service Protection |
| ISO 27001 | A.8.6 Capacity management |

## BL-SC-04 — Browser sessions are authentic and mobile code is controlled

Which scripts, macros and plug-ins may run is decided and enforced, and web sessions cannot be hijacked or forged.

Settings:

- `code.mobile_code_controlled` (must be true; applies to systems where any of `web.endpoint`, `endpoints.devices` hold; serves 800-53 SC-18, 800-171 03.13.13): Which mobile code (browser scripts, office macros, plug-ins) may run is defined, and its use is controlled and monitored.
- `web.content_security_policy` (must be true; applies to systems where `web.endpoint` holds; serves 800-53 SC-18, 800-171 03.13.13): The site sends a Content-Security-Policy that restricts script sources, without 'unsafe-inline', 'unsafe-eval' or wildcards unless each is justified in writing.
- `web.session_cookies_protected` (must be true; applies to systems where any of `web.endpoint`, `auth.users` hold; serves 800-53 SC-23, 800-171 03.13.15): Session identifiers are random, sent only in Secure, HttpOnly cookies with SameSite set, and changed at sign-in.
- `web.sessions_ended` (must be true; applies to systems where any of `web.endpoint`, `auth.users` hold; serves 800-53 SC-23, 800-171 03.13.15): Sessions are invalidated on the server at sign-out and when they time out.
- `web.forgery_protected` (must be true; applies to systems where any of `web.endpoint`, `auth.users` hold; serves 800-53 SC-23, 800-171 03.13.15): Requests that change anything are protected against cross-site request forgery.

| Framework | Requirement |
|---|---|
| 800-53 | SC-18 Mobile Code |
| 800-53 | SC-23 Session Authenticity |
| 800-171 | 03.13.13 Mobile Code |
| 800-171 | 03.13.15 Session Authenticity |

## BL-SI-03 — Software, components and protected health information are checked for tampering

Software and firmware are checked for unauthorized change, components are verified as genuine and inspected for tampering, and health information is protected against undetected alteration, at rest and in transit.

Settings:

- `integrity.software_verified` (must be true; applies to every system; serves 800-53 SI-7): Software, firmware, and the information the organization names as critical (configuration, security records) are checked for unauthorized change (signatures, checksums or integrity monitoring), and an unexpected change raises an alert.
- `integrity.components_genuine` (must be true; applies to systems where any of `deps.manifest`, `hardware.org_managed`, `endpoints.devices` hold; serves 800-53 SR-11): An anti-counterfeit procedure is followed: components (packages, images, devices) are verified as genuine when obtained, by signature, hash or trusted supplier, and suspected counterfeits are reported.
- `integrity.hardware_inspected` (must be true; applies to systems where any of `hardware.org_managed`, `endpoints.devices` hold; serves 800-53 SR-10): Devices are inspected for tampering when received, and after travel or time out of the organization's control.
- `integrity.ephi_protected` (must be true; applies to systems where `data.ephi` holds; serves HIPAA 164.312(c)(1)): Written procedures and mechanisms protect health information from improper alteration or destruction.
- `integrity.ephi_alteration_detectable` (must be true; applies to systems where `data.ephi` holds; serves HIPAA 164.312(c)(2)): A mechanism (checksums, database integrity controls, audit trails) shows whether health information has been altered or destroyed without authorization.
- `integrity.ephi_transmission` (must be true; applies to systems where `data.ephi` holds; serves HIPAA 164.312(e)(2)(i)): Health information in transit is protected so it is not improperly modified without detection until disposed of.

| Framework | Requirement |
|---|---|
| 800-53 | SI-7 Software, Firmware, and Information Integrity |
| 800-53 | SR-10 Inspection of Systems or Components |
| 800-53 | SR-11 Component Authenticity |
| HIPAA | 164.312(c)(1) Integrity |
| HIPAA | 164.312(c)(2) Mechanism to authenticate ePHI |
| HIPAA | 164.312(e)(2)(i) Integrity controls |

## BL-CM-04 — Only authorized software runs, used within its licences

Software runs only if it is on an approved list, and software, code and other material are used within their licences.

Settings:

- `software.allowed_by_exception` (must be true; applies to every system; serves 800-171 03.04.08): Only software on an approved list may run (deny all, permit by exception), and the list is reviewed.
- `software.licences_tracked` (must be true; applies to every system; serves 800-53 CM-10, ISO 27001 A.5.32): Software and associated documentation are used within their contracts and copyright, with licence quantities tracked.
- `software.file_sharing_controlled` (must be true; applies to every system; serves 800-53 CM-10): Peer-to-peer file sharing is controlled so it cannot be used to copy or distribute copyrighted work.
- `ip.rights_respected` (must be true; applies to every system; serves ISO 27001 A.5.32): Code, images, text and other material the system uses are within their licences or ownership, including open-source licence terms.

| Framework | Requirement |
|---|---|
| 800-53 | CM-10 Software Usage Restrictions |
| 800-171 | 03.04.08 Authorized Software – Allow by Exception |
| ISO 27001 | A.5.32 Intellectual property rights |

## BL-IA-05 — Users from outside the organization are identified and authenticated

Customers, partners and other outside users are uniquely identified and authenticated before they reach anything protected, through identity providers the organization has approved.

Settings:

- `external.identified` (must be true; applies to systems where any of `auth.users`, `web.endpoint` hold; serves 800-53 IA-8): Users from outside the organization, and processes acting for them (API clients), are uniquely identified and authenticated before using protected functions.
- `external.providers_approved` (must be true; applies to systems where any of `auth.users`, `web.endpoint` hold; serves 800-53 IA-8): Outside identity providers and credentials the system accepts (social sign-in, a customer's single sign-on) are approved and listed.

| Framework | Requirement |
|---|---|
| 800-53 | IA-8 Identification and Authentication (Non-organizational Users) |

## BL-AC-03 — Information flows only where it is allowed

Where information may flow, inside the system and out of it, is decided and enforced; what anyone may do without signing in is listed; and internal connections between components are authorized.

Settings:

- `flow.enforced` (must be true; applies to every system; serves 800-53 AC-4, 800-171 03.01.03): Where information may flow between parts of the system and outside it is defined, and enforced by network rules, service permissions or data-loss controls.
- `flow.unauthenticated_actions_listed` (must be true; applies to systems where `web.endpoint` holds; serves 800-53 AC-14): What anyone may do without signing in is listed with the reason, and nothing else is possible without signing in.
- `flow.internal_connections_authorized` (must be true; applies to every system; serves 800-53 CA-9): Each internal connection between components (services, databases, queues) is authorized, with its interface, security requirements and the data it carries recorded, is reviewed, and is ended when the conditions the record sets are met.

| Framework | Requirement |
|---|---|
| 800-53 | AC-4 Information Flow Enforcement |
| 800-53 | AC-14 Permitted Actions Without Identification or Authentication |
| 800-53 | CA-9 Internal System Connections |
| 800-171 | 03.01.03 Information Flow Enforcement |

## BL-SI-05 — Applications check their input, fail safely and protect memory

Applications check what they are given before using it, say nothing useful to an attacker when they fail, run with memory protections on, and are built to security requirements set at the start.

Settings:

- `app.input_validated` (must be true; applies to every system; serves 800-53 SI-10): Input is checked for valid syntax and meaning (types, lengths, allowed values) before it is used.
- `app.errors_safe` (must be true; applies to every system; serves 800-53 SI-11): Error messages to users reveal nothing an attacker could use; full details go only to logs that named roles can read.
- `app.memory_protected` (must be true; applies to every system; serves 800-53 SI-16): Memory protections are on (non-executable memory and address randomisation are not turned off), or the code runs in a memory-safe language and runtime.
- `app.security_requirements` (must be true; applies to every system; serves ISO 27001 A.8.26): Security requirements are identified, written and approved when applications are developed or acquired.

| Framework | Requirement |
|---|---|
| 800-53 | SI-10 Information Input Validation |
| 800-53 | SI-11 Error Handling |
| 800-53 | SI-16 Memory Protection |
| ISO 27001 | A.8.26 Application security requirements |

## BL-SA-04 — Administrators and users have documentation for using the system securely

The people who run and use the system have documentation covering secure configuration, secure use, and known weaknesses, kept where they can find it.

Settings:

- `docs.administrators` (must be true; applies to every system; serves 800-53 SA-5): Administrator documentation covers secure configuration, installation and operation, effective use and maintenance of the security and privacy functions, and the known weaknesses of privileged functions.
- `docs.users` (must be true; applies to systems where `auth.users` holds; serves 800-53 SA-5): User documentation covers the security and privacy functions users have, how to use the system securely, and users' responsibilities.
- `docs.available` (must be true; applies to every system; serves 800-53 SA-5): The documentation is kept where those roles can reach it and updated when the system changes; where a supplier's documentation cannot be obtained, the attempts and the response are recorded.

| Framework | Requirement |
|---|---|
| 800-53 | SA-5 System Documentation |
