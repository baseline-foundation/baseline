# Crosswalk 0.6.0 — mapping notes

Five new controls, the first tier-1 batch from the coverage audit. Each takes the requirements the audit planned for it, and each is tested by one deterministic check reading the system's security settings record (`evidence/security-settings.json`) against `catalog/settings.json`. The settings' limits are Baseline's floors. SP 800-53 and SP 800-171 leave most of them organization-defined, so a stricter value set by an authorization or framework the system answers to takes precedence.

## BL-AU-03 — Security logs are kept long enough, protected from change and correctly timed

Each requirement is about a property of the logs themselves rather than about collecting them (BL-AU-01) or reviewing them (BL-AU-02): storage that does not run out (AU-4), synchronized time stamps (AU-8, 03.03.07, A.8.17), protection from change and deletion (AU-9, 03.03.08, A.5.33), and retention (AU-11, A.5.33, and HIPAA's six-year documentation rule, 164.316(b)(2)(i), which raises the floor where health information is handled). The record sets one value per property; Terraform log groups are read directly.

| Framework | Requirement |
|---|---|
| 800-53 | AU-4 Audit Log Storage Capacity |
| 800-53 | AU-8 Time Stamps |
| 800-53 | AU-9 Protection of Audit Information |
| 800-53 | AU-11 Audit Record Retention |
| 800-171 | 03.03.07 Time Stamps |
| 800-171 | 03.03.08 Protection of Audit Information |
| ISO 27001 | A.5.33 Protection of records |
| ISO 27001 | A.8.17 Clock synchronization |
| HIPAA | 164.316(b)(2)(i) Time limit (retain 6 years) |

## BL-SC-03 — No administrative interface is open to the internet, and workloads are isolated

Boundary protection (SC-7, 03.13.01) and deny-by-default (03.13.06) are tested by the record and, where infrastructure code exists, by reading security groups. Separation of administration from user functions (SC-2) and isolation from other workloads and processes (SC-4, SC-39, 03.13.04) are recorded settings. ISO A.8.20 to A.8.22 (network security, network services, segregation) and HIPAA's clearinghouse isolation (164.308(a)(4)(ii)(A), applying only to clearinghouses handling health information) are recorded settings with evidence.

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

Device lock (AC-11, 03.01.10), session termination (AC-12, 03.01.11, HIPAA automatic logoff 164.312(a)(2)(iii)) and network disconnect (SC-10, 03.13.09) are numeric settings with Baseline's floors. The system use notification (AC-8, 03.01.09) is a recorded setting with evidence of the notice; where only a provider's sign-in is used, the provider's notice is recorded.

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

Unsuccessful logon attempts (AC-7, 03.01.08) is a numeric setting. Log-in monitoring (HIPAA 164.308(a)(5)(ii)(C)), obscured authentication feedback (IA-6, 03.05.11), re-authentication (IA-11) and replay resistance (03.05.04) are recorded settings with evidence.

| Framework | Requirement |
|---|---|
| 800-53 | AC-7 Unsuccessful Logon Attempts |
| 800-53 | IA-6 Authentication Feedback |
| 800-53 | IA-11 Re-authentication |
| 800-171 | 03.01.08 Unsuccessful Logon Attempts |
| 800-171 | 03.05.04 Replay-Resistant Authentication |
| 800-171 | 03.05.11 Authentication Feedback |
| HIPAA | 164.308(a)(5)(ii)(C) Log-in monitoring |

## BL-IA-04 — Every person has their own account, and authenticators are managed

Unique identification (IA-4, 03.05.01, 03.05.05, HIPAA 164.312(a)(2)(i)) and disabling unused accounts (IA-4, 03.05.05) are recorded settings. Device identification (IA-3, 03.05.02) applies where people use devices or the organization manages hardware. Authenticator management (03.05.12) is tested by the minimum password length and by default credentials being changed.

| Framework | Requirement |
|---|---|
| 800-53 | IA-3 Device Identification and Authentication |
| 800-53 | IA-4 Identifier Management |
| 800-171 | 03.05.01 User Identification and Authentication |
| 800-171 | 03.05.02 Device Identification and Authentication |
| 800-171 | 03.05.05 Identifier Management |
| 800-171 | 03.05.12 Authenticator Management |
| HIPAA | 164.312(a)(2)(i) Unique user identification |
