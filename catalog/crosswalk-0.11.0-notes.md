# Crosswalk 0.11.0 — mapping notes

This release counts the SP 800-53 moderate baseline's control enhancements, 110 of them, alongside its 177 base controls, and maps the 105 that had no Baseline control. SP 800-53 is now 287 of 287, and every counted requirement in the seven frameworks has a Baseline control: 713 of 713.

An enhancement applies only where its base control does: the applicability rules decide it by its base control's rule unless a rule names it. A mapping to an enhancement still also counts for its base control.

Most enhancements are mapped to the control that already covers their base control. Where that control is a settings control, the enhancement is served by an existing setting that does what it asks (for example AC-17(2), encrypted remote access, by `remote.encrypted`). Elsewhere a new judgment check names the enhancement's elements. One control is new: BL-SC-09, for connections to outside networks (SC-7(4), SC-7(7), SC-7(8)), which no setting covers.

These mappings are proposals and still need review (status: seed). An AI agent (Claude) drafted them on 2026-12-26, from the enhancement titles and their statements in NIST SP 800-53 Rev. 5. Check them against NIST's text.

## By control

| Baseline control | Enhancements added | How they are evidenced |
|---|---|---|
| BL-AC-01 Account lifecycle is managed and evidenced | AC-2(1) Automated System Account Management; AC-2(2) Automated Temporary and Emergency Account Management; AC-2(3) Disable Accounts; AC-2(4) Automated Audit Actions; AC-2(5) Inactivity Logout; AC-2(13) Disable Accounts for High-risk Individuals; IA-12(2) Identity Evidence; IA-12(3) Identity Evidence Validation and Verification; IA-12(5) Address Confirmation; IA-4(4) Identify User Status | `chk-account-management-automated`, `chk-identity-evidence` |
| BL-AC-02 Access is enforced by policy, not convention | AC-6(1) Authorize Access to Security Functions; AC-6(2) Non-privileged Access for Nonsecurity Functions; AC-6(5) Privileged Accounts; AC-6(7) Review of User Privileges; AC-6(9) Log Use of Privileged Functions; AC-6(10) Prohibit Non-privileged Users from Executing Privileged Functions | `chk-least-privilege-depth` |
| BL-IA-01 Multi-factor authentication for privileged and remote access | IA-2(8) Access to Accounts — Replay Resistant; IA-2(12) Acceptance of PIV Credentials; IA-8(1) Acceptance of PIV Credentials from Other Agencies; SA-4(10) Use of Approved PIV Products | `chk-replay-resistant-authentication` |
| BL-IA-02 Secrets are not stored in source | IA-5(2) Public Key-based Authentication | `chk-pki-authentication` |
| BL-AU-01 Security-relevant events are logged with sufficient content | AU-3(1) Additional Audit Information | `chk-audit-additional-content` |
| BL-AU-02 Logs are reviewed and anomalies are actioned | AU-6(1) Automated Process Integration; AU-6(3) Correlate Audit Record Repositories; AU-7(1) Automatic Processing; SI-4(2) Automated Tools and Mechanisms for Real-time Analysis; SI-4(4) Inbound and Outbound Communications Traffic; SI-4(5) System-generated Alerts | `chk-monitoring-automation` |
| BL-CA-01 Automated security controls show they are still running | CA-7(1) Independent Assessment; CA-7(4) Risk Monitoring | `chk-continuous-monitoring-independence` |
| BL-CM-01 A baseline configuration exists and is version controlled | CM-2(2) Automation Support for Accuracy and Currency; CM-2(3) Retention of Previous Configurations; CM-2(7) Configure Systems and Components for High-risk Areas | `chk-baseline-configuration-maintained` |
| BL-CM-02 Changes are reviewed before they reach production | CM-3(2) Testing, Validation, and Documentation of Changes; CM-3(4) Security and Privacy Representatives; CM-4(2) Verification of Controls | `chk-change-testing-representation` |
| BL-CM-03 Least functionality — unused services and ports are off | CM-7(1) Periodic Review; CM-7(2) Prevent Program Execution; CM-7(5) Authorized Software — Allow-by-exception | `chk-software-allowlist` |
| BL-RA-01 Dependencies are scanned and known vulnerabilities are tracked | RA-5(2) Update Vulnerabilities to Be Scanned; RA-5(5) Privileged Access; RA-5(11) Public Disclosure Program | `chk-vulnerability-scanning-scope` |
| BL-SI-01 Flaws are remediated within a defined window | SI-2(2) Automated Flaw Remediation Status | `chk-flaw-remediation-status-automated` |
| BL-CP-01 Backups exist and restoration has been tested | CP-9(1) Testing for Reliability and Integrity; CP-9(8) Cryptographic Protection; CP-10(2) Transaction Recovery | `chk-backup-integrity` |
| BL-IR-01 An incident response process exists and has been exercised | IR-3(2) Coordination with Related Plans; IR-4(1) Automated Incident Handling Processes; SI-7(7) Integration of Detection and Response | `chk-incident-handling-integration` |
| BL-AU-03 Security logs are kept long enough, protected from change and correctly timed | AU-9(4) Access by Subset of Privileged Users | its existing settings |
| BL-SC-03 No administrative interface is open to the internet, and workloads are isolated | SC-7(3) Access Points; SC-7(5) Deny by Default — Allow by Exception | its existing settings |
| BL-AC-06 Idle devices lock, idle sessions end, and sign-in shows a notice of authorized use | AC-11(1) Pattern-hiding Displays | its existing settings |
| BL-IA-04 Every person has their own account, and authenticators are managed | IA-5(1) Password-based Authentication; IA-5(6) Protection of Authenticators | its existing settings |
| BL-AC-07 Remote access is authorized, encrypted, routed through managed points and monitored | AC-17(1) Monitoring and Control; AC-17(2) Protection of Confidentiality and Integrity Using Encryption; AC-17(3) Managed Access Control Points; AC-17(4) Privileged Commands and Access | its existing settings |
| BL-SC-09 Connections to outside networks are controlled | SC-7(4) External Telecommunications Services; SC-7(7) Split Tunneling for Remote Devices; SC-7(8) Route Traffic to Authenticated Proxy Servers | `chk-external-connections` |
| BL-SI-04 Email the organization runs, or has hosted in its domain, is filtered for spam | SI-8(2) Automatic Updates | its existing settings |
| BL-CP-03 Backups and processing can continue somewhere else | CP-6(1) Separation from Primary Site; CP-7(1) Separation from Primary Site | its existing settings |
| BL-SI-03 Software, components and protected health information are checked for tampering | SI-7(1) Integrity Checks | its existing settings |
| BL-IA-05 Users from outside the organization are identified and authenticated | IA-8(2) Acceptance of External Authenticators; IA-8(4) Use of Defined Profiles | its existing settings |
| BL-IR-03 Incidents are reported inside the organization and to those who must be told | IR-6(1) Automated Reporting; IR-6(3) Supply Chain Coordination; IR-7(1) Automation Support for Availability of Information and Support | `chk-incident-reporting-support` |
| BL-PS-01 People accept the rules of use and confidentiality before they get access | PL-4(1) Social Media and External Site/Application Usage Restrictions | `chk-social-media-rules` |
| BL-MP-02 The devices and media that hold the system's information are controlled | AC-18(1) Authentication and Encryption; AC-18(3) Disable Wireless Networking; AC-19(5) Full Device or Container-based Encryption | `chk-wireless-and-device-encryption` |
| BL-RA-02 Risks to the system are assessed and treated, and its information is classified | RA-3(1) Supply Chain Risk Assessment; SA-15(3) Criticality Analysis | `chk-supply-chain-and-criticality` |
| BL-SR-01 Suppliers, cloud services and information exchanges are under agreement | AC-20(1) Limits on Authorized Use; AC-20(2) Portable Storage Devices — Restricted Use; SA-9(2) Identification of Functions, Ports, Protocols, and Services | `chk-external-systems-use` |
| BL-CP-02 A continuity plan keeps the system available through disruption, and it is tested | CP-2(1) Coordinate with Related Plans; CP-2(3) Resume Mission and Business Functions; CP-2(8) Identify Critical Assets; CP-4(1) Coordinate with Related Plans; CP-6(3) Accessibility; CP-7(2) Accessibility; CP-7(3) Priority of Service; CP-8(1) Priority of Service Provisions; CP-8(2) Single Points of Failure | `chk-continuity-plan-depth` |
| BL-PE-01 The places that hold the system's equipment and information are physically protected | PE-6(1) Intrusion Alarms and Surveillance Equipment; PE-13(1) Detection Systems — Automatic Activation and Notification | `chk-physical-monitoring-alarms` |
| BL-SR-02 Supply-chain risk is managed, including for outsourced development | SA-4(1) Functional Properties of Controls; SA-4(2) Design and Implementation Information for Controls; SA-4(9) Functions, Ports, Protocols, and Services in Use; SR-2(1) Establish SCRM Team; SR-11(1) Anti-counterfeit Training; SR-11(2) Configuration Control for Component Service and Repair | `chk-acquisition-and-scrm` |
| BL-AT-01 People are trained for security, for their role, and for incidents and contingencies | AT-2(2) Insider Threat; AT-2(3) Social Engineering and Mining | `chk-awareness-insider-social` |
| BL-CM-05 Where the system's information lives, and its components, are recorded | CM-8(1) Updates During Installation and Removal; CM-8(3) Automated Unauthorized Component Detection; CM-12(1) Automated Tools to Support Information Location | `chk-inventory-automation` |
| BL-MA-01 Maintenance of the system is controlled, timely and done by authorized people | MA-3(1) Inspect Tools; MA-3(2) Inspect Media; MA-3(3) Prevent Unauthorized Removal | `chk-maintenance-tools-inspected` |
