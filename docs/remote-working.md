# Remote working rules — the Baseline Foundation

Approved 2026-12-30 by the Maintainer · Reviewed with the policies, at least once a year (BL-AC-07)

The Foundation has one maintainer, who works from home. These rules cover any computer or phone used to
work on the repository, the hosting account or the Foundation's email.

1. **The device.** Use a computer that only you use, with permission if someone else owns it, kept on a
   supported operating system with automatic updates on.
   Full-disk encryption (FileVault) is on. The screen locks after at most 15 minutes idle and needs your
   password or Touch ID to unlock.
2. **Sign-in.** Every account that can change the Foundation's code, site or email uses two-factor sign-in.
   Passwords are kept in a password manager, never in files, notes or chat.
3. **Networks.** Work over your home network or a phone hotspot. On public Wi-Fi, use only HTTPS sites and
   the provider's own consoles; don't use FTP or plain-text logins there.
4. **Screens and storage.** Don't work on the hosting account or security reports where others can see the
   screen. Keep Foundation files in the repository or the provider's console, not on USB drives or personal
   cloud folders.
5. **Lost or stolen device.** Within a day: sign out of GitHub and the hosting account from another device,
   change their passwords, revoke the device's tokens and SSH keys, and record it as a security event.
6. **AI agents.** Agents that work on the Foundation (see `ai-inventory.json`) run in their providers'
   workspaces, never get passwords, and push only branches; the maintainer merges.
7. **Review.** These rules are reviewed with the policies, at least once a year.
