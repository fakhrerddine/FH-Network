# FH Network

FH Network is a multi-page dashboard prototype hosted with GitHub Pages.

## Main entry points

- [Cloud Dashboard V2.2](index.html) — Supabase sign-in and account-scoped dashboard records.
- [FH Control Dashboard V1.2](FH%20Control%20Dashboard/index.html) — local master control prototype and module registry.
- [FH Main Server](FH%20Main%20Server/index.html) — directory of standalone modules.
- [FH Mother Server](FH%20Mother%20Server.html) — proposal and decision-record prototype.
- [FH Monitoring](FH%20Monitoring/index.html) — manually entered project status records.

## Published modules

- Auto Analysis — metadata only (file name, extension, size).
- Dispatch Engine — destination planning and manual approval; no file movement.
- Core Engines — engine catalogue; registration does not execute code.
- Security Engine — policy and event register; not antivirus or live protection.
- Memory System — temporary and permanent memory records.
- Data Management Engine — metadata registry and duplicate flagging.
- Smart Grouping Engine — grouping suggestions from registered metadata.
- Backup & Recovery Engine — local IndexedDB backup copies, SHA-256 verification, and separate-copy recovery.
- Temporary Memory and Permanent Memory pages — views over the same browser memory store.

## Data and safety notes

- The Cloud Dashboard uses Supabase account authentication and row-level policies.
- Standalone module prototypes store their records in browser storage (localStorage or IndexedDB) on the current site origin.
- Browser-local module records are not automatically synchronized to Supabase or to another device.
- Do not upload private backup exports, passwords, API keys, or personal records to this public repository.
- No module in this repository controls Windows, scans for malware, monitors the live network, or moves/deletes files automatically.
- Human review is required before sensitive decisions. Keep independent backups of important files.

## Deployment

GitHub Pages publishes the repository from the `main` branch. Allow the Pages workflow to finish after commits before testing the live pages.
