# Cloud Storage & Backend-as-a-Service Audit (code-detectable — SAST-EXT-15)

**Classes:** CWE-639 / CWE-284 (object-level authz on storage keys), CWE-732 (public ACL), CWE-200 (over-long or unscoped signed URLs), CWE-285 (Firebase/Supabase rules), CWE-798 (privileged BaaS key in client).
**When:** Repo uses S3/GCS/Azure Blob SDKs, pre-signed / SAS URLs, Firebase (Firestore, RTDB, Storage), or Supabase. Runs regardless of active language pack. Deepens `iac-misconfig-scan.md` (bucket policy in Terraform) — this file covers **application code and rule files**.

**Strict zero-FP rule:** Apply **PRESIGN-ADJ-01** and **BAAS-ADJ-01** (`precision-false-positive-adjudication.md`).

---

## Part 1 — Pre-signed / SAS URLs and object keys

| # | Vulnerable | Safe |
|---|------------|------|
| P1 | `getSignedUrl('getObject', { Key: req.query.key })`, `generate_presigned_url(Params={'Key': request.args['key']})`, `blob.generate_signed_url()` / `generateSasUrl` on a user-supplied key **without** checking the key belongs to the caller | Key derived from DB record owned by `req.user` (`files.findOne({id, ownerId})` → `record.s3Key`) or prefix-enforced `users/${req.user.id}/` after normalization |
| P2 | Upload pre-sign with client-chosen `Key` (overwrite others' objects, write to `public/`), or `Conditions` missing `content-length-range` / `Content-Type` | Server-generated key; POST policy with `["starts-with", "$key", "uploads/<uid>/"]`, size range, fixed content type |
| P3 | `Expires`/`expiresIn` > 7 days for private documents (KYC, invoices, statements), or SAS with `sp=racwdl` / account-level SAS for read use | Short expiry (minutes), least privilege permission |
| P4 | Prefix check on raw key: `key.startsWith(\`users/${uid}/\`)` while key may contain `../` or URL-encoded segments | Reject `..`, normalize, or never accept keys from client |
| P5 | `ACL: 'public-read'` / `public-read-write`, `makePublic()`, `blob.make_public()`, `PublicAccess: 'container'` on user documents | Private ACL + signed URL / CDN with auth |
| P6 | Bucket/container name from request (`Bucket: req.body.bucket`) | Fixed bucket from config |

## Part 2 — Firebase

Read `firestore.rules`, `database.rules.json`, `storage.rules`, `firebase.json`.

| # | Vulnerable rule | Note |
|---|-----------------|------|
| F1 | `allow read, write: if true;` / `".read": true, ".write": true` on non-public data | Critical when collection holds user/PII/payment data |
| F2 | `allow read, write: if request.auth != null;` on per-user collections | Any signed-in user (including anonymous auth if enabled) reads/writes everyone's docs → IDOR |
| F3 | Missing `request.auth.uid == userId` / `resource.data.ownerId == request.auth.uid` on user paths | |
| F4 | Write rules that don't restrict fields (`request.resource.data.keys().hasOnly([...])`) → client sets `role: 'admin'`, `balance` | Mass assignment in rules |
| F5 | `allow read: if request.time < timestamp.date(...)` test-mode expiry rule shipped | |
| F6 | Storage rules `allow read, write: if true` or no `request.resource.size` / `contentType` limits | |
| F7 | Admin SDK service-account JSON (`"type": "service_account"`, `private_key`) in repo or client bundle | Secret — redact value |

Firebase web `apiKey` in client config is **public by design** — never report it alone.

## Part 3 — Supabase

| # | Vulnerable | Note |
|---|------------|------|
| S1 | `service_role` key in frontend code / `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE*` / `VITE_*SERVICE*` | Bypasses RLS entirely → Critical |
| S2 | Migration creates table in `public` schema without `alter table ... enable row level security` | Anon key reads/writes all rows |
| S3 | `create policy ... using (true)` / `with check (true)` on user-owned tables | |
| S4 | Policy uses `auth.role() = 'authenticated'` instead of `auth.uid() = user_id` on per-user rows | Horizontal IDOR |
| S5 | `security definer` functions callable via RPC without internal `auth.uid()` check | Privilege escalation |
| S6 | Storage bucket created `public: true` for private files | |

The Supabase **anon** key in client code is public by design — report only together with S2–S4.

---

## Detection

```bash
G='-g !node_modules/** -g !dist/** -g !build/** -g !vendor/**'
rg -n "getSignedUrl|createPresignedPost|getSignedUrlPromise|presign|generate_presigned_(url|post)|generate_signed_url|generateSasUrl|generateBlobSASQueryParameters|BlobSasBuilder|signedUrl" -i $G
rg -n "putObject|PutObjectCommand|upload\(\s*\{|Key\s*:|Bucket\s*:\s*req|ACL\s*:\s*['\"]public|makePublic|make_public|PublicAccess" $G
rg --files -g 'firestore.rules' -g 'storage.rules' -g 'database.rules.json' -g 'firebase.json' $G
rg -n "allow (read|write|read, write)\s*:\s*if (true|request\.auth != null)|\"\.(read|write)\"\s*:\s*true" $G
rg -n "service_role|SERVICE_ROLE|\"type\"\s*:\s*\"service_account\"" $G
rg -n "create table|enable row level security|create policy|using \(true\)|with check \(true\)|security definer|auth\.role\(\)" -i --glob '*.sql' $G
```

## G0–G5 gates

- **G0:** Key/bucket/rule path is reachable by attacker input (request param, client SDK direct access for Firebase/Supabase).
- **G2:** No ownership or rule restriction on that exact key/collection/table.
- **G3:** Not compensated by a deny-all bucket policy in IaC within the repo, a backend proxy that is the only client, or a server-side ownership lookup.
- **G4:** Sensitive data (PII, KYC, financial, auth) or privileged write is exposed.

## FP traps

**PRESIGN-ADJ-01:** key comes from a DB row filtered by the authenticated owner; key prefix enforced after rejecting `..`/encoded slashes; object is intentionally public (product images, avatars, marketing assets); long expiry on public-by-design content; signing code only in admin-only route with role check.
**BAAS-ADJ-01:** rules file is for the emulator/test project only (`firebase.json` emulator target, `*.test.rules`); collection is intentionally public read-only (catalog, config) with writes denied; Firestore/Supabase client never used by the app (all access via Admin SDK on the backend with its own authz — then audit backend instead); anon key alone.

## Reporting

- **ID:** `VULN-NNN`; one instance per rule block / sign call / migration table.
- **Burp PoC:** P1/P2 — request to the signing endpoint with another user's key (`?key=users/OTHER_ID/kyc.pdf`); Firebase/Supabase — REST call with the public client key: `GET https://firestore.googleapis.com/v1/projects/<id>/databases/(default)/documents/<collection>` or `GET https://<ref>.supabase.co/rest/v1/<table>?select=*` with `apikey: <anon>` header (placeholder values only).
