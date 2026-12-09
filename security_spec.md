# NagarSetu AI Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. Every `CivicReport` must have a valid `report_id` matching `^[a-zA-Z0-9_\-]+$` and `reporterUid` equal to `request.auth.uid` on creation.
2. `Draft` reports have `visibility == "private"` and are readable and editable only by `reporterUid` (or a verified admin).
3. `Submitted`, `Under Review`, and `Resolved` reports have `visibility == "public"` and contain no PII (`email`, `phone`, or private credentials).
4. Citizens can create `Draft` or `Submitted` reports for themselves, update their own `Draft` reports (including submitting `Draft` -> `Submitted`), and delete only their own `Draft` reports.
5. Only a verified Civic Reviewer/Admin can transition a report to `Under Review` or `Resolved` or attach `reviewer_note`.
6. Once a report reaches `Resolved`, non-admin users cannot modify or reopen it (Terminal State Locking).
7. `UserProfile` documents in `/users/{userId}` store private PII (`email`) and are accessible exclusively by `request.auth.uid == userId`.
8. Server timestamps (`createdAt`, `updatedAt`) must equal `request.time` and `createdAt` and `reporterUid` are immutable after creation.

## 2. Adversarial "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Identity Spoofing on Create**: User A attempts to create a `civic_reports` doc with `reporterUid: "user_B"`.
2. **Unverified Email Write**: User with `email_verified: false` attempts to create a `civic_reports` doc.
3. **Ghost / Shadow Field Injection**: User includes extra field `"isVerifiedByGov": true` on `create`.
4. **Privilege Escalation on Create**: Citizen attempts to create a report directly with `status: "Resolved"` and `visibility: "public"`.
5. **Cross-User Draft Read**: User B attempts `get` on User A's `Draft` (`visibility: "private"`).
6. **Blanket List Scraping of Drafts**: User B runs `list` query without restricting to public submitted reports or own UID.
7. **Status Shortcutting on Update**: Citizen attempts to update their `Submitted` report directly to `status: "Resolved"`.
8. **Terminal State Mutation**: Citizen attempts to edit `description` of a report whose existing `status == "Resolved"`.
9. **Immutable Timestamp Tampering**: Citizen attempts to overwrite `createdAt` or submit a forged past `updatedAt != request.time`.
10. **Path Variable ID Poisoning**: Attacker attempts to write `/civic_reports/../../etc/passwd` or a 500-char ID string.
11. **Array / Payload Exhaustion**: Attacker attempts to submit `safety_concerns` with 50 items or `image_preview_url` > 180,000 bytes.
12. **PII Blanket Read**: Authenticated User B attempts `get` or `list` on `/users/user_A`.
