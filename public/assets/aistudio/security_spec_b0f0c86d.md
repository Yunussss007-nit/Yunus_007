# Security Specification — Neon Tag Firestore

## 1. Data Invariants
1. Every document in `/players/{playerId}` belongs exclusively to `request.auth.uid == playerId` and must enforce `incoming().ownerId == request.auth.uid`.
2. Unauthenticated requests (`request.auth == null`) have zero read or write access anywhere.
3. Cross-user `get`, `list`, `create`, `update`, or `delete` operations on `/players/{playerId}` are strictly denied.
4. No PII (`email`, `phone`, `address`) is stored in `/players/{playerId}`.
5. `ownerId` and `createdAt` are immutable once created (`incoming().ownerId == existing().ownerId && incoming().createdAt == existing().createdAt`).
6. `createdAt` on create and `updatedAt` on create/update must equal `request.time`.
7. All strings, integers, maps, and arrays must pass strict key allowlists (`hasAll` + `hasOnly`), type checks, and bounded size limits (`unlockedGuns.size() >= 1 && unlockedGuns.size() <= 30`, `playerName.size() <= 18`).

## 2. The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. Unauthenticated read on `/players/user_a` (`auth: null`).
2. Cross-user read on `/players/user_b` by `user_a`.
3. Collection-wide `list` query on `/players` by `user_a`.
4. Identity spoofing on create: `user_a` writing `/players/user_a` with `ownerId: "user_b"`.
5. Path hijacking on create: `user_a` writing `/players/user_b` with `ownerId: "user_a"`.
6. Shadow field injection ("Ghost Field"): adding `isAdmin: true` or `role: "admin"` to `/players/user_a`.
7. Client timestamp spoofing: setting `createdAt` or `updatedAt` to a past/future hardcoded timestamp instead of `request.time`.
8. Mutating immutable `ownerId` or `createdAt` on update.
9. Value poisoning: setting `coins: -999` or `coins: "infinite"`.
10. Array overflow DoS: submitting `unlockedGuns` with 35 entries (> 30 limit) or empty `[]`.
11. Oversized string DoS: setting `playerName` to 500 characters (> 18 limit) or `playerId` path variable > 128 chars / invalid characters.
12. Invalid `authType` enum (e.g. `authType: "superuser"`).
