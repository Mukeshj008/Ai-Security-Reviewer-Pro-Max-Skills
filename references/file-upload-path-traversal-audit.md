# File Upload & Path Traversal Deep Audit (code-detectable — SAST-EXT-13)

**Classes:** CWE-22 / CWE-23 / CWE-36 (path traversal, relative + absolute), CWE-59 (symlink following), CWE-434 (unrestricted upload), CWE-409 (archive bomb), CWE-73 (external control of file name), client-side path traversal (CSPT).
**When:** **Always** when any lang-pack L10 or L11 sweep hits, or any upload / file-serve / archive / image-processing code exists. Runs **regardless of which language pack is active** — it deepens L10/L11, it does not replace them.

**Strict zero-FP rule:** Apply **PATH-ADJ-01** and **UPLOAD-ADJ-01** (`precision-false-positive-adjudication.md`). A filesystem call is not a finding. Prove: attacker-controlled path component → filesystem/storage sink → no effective confinement **on that exact path** (read the guard, do not assume it).

---

## Part 1 — Path traversal

### 1.1 Sources (trace every one, including second-order)

| Source | Example |
|--------|---------|
| Route/query/body params | `req.params.file`, `request.args['name']`, `@RequestParam String path`, `$_GET['f']` |
| Upload filename | multer `file.originalname`, Spring `getOriginalFilename()`, Flask `file.filename`, PHP `$_FILES['x']['name']`, Go `header.Filename` |
| Archive entry names | `ZipEntry.getName()`, `zipfile.namelist()`, `tar.getmembers()`, `adm-zip getEntries()`, `archive/zip f.Name` |
| Headers / cookies | `X-File-Name`, `Accept-Language` → locale template path, theme cookie → include path |
| **Second-order** | filename/path stored in DB from an earlier request, then used in `fs.read`/`send_file` later (read the write side) |
| Message queue / webhook payloads | `job.data.path`, S3 event `key` used in local `open()` |

### 1.2 Sinks by language

| Language | Read / serve | Write / delete / include |
|----------|--------------|--------------------------|
| Node | `fs.readFile/createReadStream`, `res.sendFile/download` (no `root`), `fs.promises.*` | `fs.writeFile/unlink/rename/mkdir/rm`, `require(user)`, template `res.render(user)` |
| Python | `open()`, `send_file`, `send_from_directory` (safe), `FileResponse`, `Path.read_*` | `shutil.copy/move/rmtree`, `os.remove`, `zipfile.extractall`, `tarfile.extractall` (no `filter='data'`) |
| Java/Kotlin | `new File(base, user)`, `Paths.get(base).resolve(user)`, `Files.readAllBytes`, `ResourceLoader.getResource("file:"+x)`, `ServletContext.getResourceAsStream` | `Files.write/copy/delete`, `MultipartFile.transferTo(new File(dir, name))`, JSP include |
| Go | `os.Open`, `os.ReadFile`, `http.ServeFile(w, r, user)` | `os.Create`, `os.WriteFile`, `os.RemoveAll` |
| PHP | `file_get_contents`, `readfile`, `fopen` | `include/require` (LFI→RCE), `move_uploaded_file`, `unlink` |
| .NET | `File.ReadAllText`, `PhysicalFile`, `Path.Combine` | `File.WriteAllBytes`, `IFormFile.CopyTo` |
| Ruby | `File.read`, `send_file`, `render file:` | `File.write`, `FileUtils.rm_rf` |

### 1.3 Guards that look safe but are NOT (keep the finding)

| Pattern | Why it fails |
|---------|--------------|
| `path.join(base, user)` / `os.path.join(base, user)` / `filepath.Join` alone | Normalizes but does not confine; `../` escapes |
| Python `os.path.join('/base', user)` where `user='/etc/passwd'` | Absolute second arg **discards** base |
| Java `Paths.get(base).resolve(user)` with absolute `user`; .NET `Path.Combine(base, "C:\\x")` | Absolute arg wins |
| `startsWith(base)` without trailing separator | `/srv/app` prefix matches `/srv/app-secrets/` |
| `startsWith` on the **unnormalized** string | `base/../../etc` starts with `base` |
| `user.replace('../', '')` single pass | `....//` → `../` |
| Deny-list of `..` only | URL-encoded `%2e%2e%2f` decoded **after** the check, `..\` on Windows, Unicode full-width dots normalized later |
| `filepath.Clean(user)` then Join | `Clean("../../x")` keeps the leading `..` |
| Check on `realpath` but open the original string | TOCTOU / symlink swap |
| Extension allow-list on `endsWith('.pdf')` only | `../../etc/passwd%00.pdf` on legacy runtimes; `../config.pdf` still traverses directories |

### 1.4 Effective confinement (→ PATH-ADJ-01 Appendix A when present on the exact path)

- Node: `const p = path.resolve(base, user); if (!p.startsWith(path.resolve(base) + path.sep)) reject;` or `res.sendFile(name, { root })` or `express.static`.
- Python: `send_from_directory`, `werkzeug.utils.safe_join`, `Path(base).joinpath(u).resolve().is_relative_to(Path(base).resolve())`.
- Java: `base.resolve(u).normalize().toRealPath()` then `.startsWith(base.toRealPath())`.
- Go: `filepath.IsLocal(u)` (1.20+), `os.Root` (1.24+), or `filepath.Rel` result not starting with `..`.
- Value is mapped through a server-side allow-list / DB id → stored path, never the raw input.
- Input validated as strict regex `^[A-Za-z0-9_-]{1,64}$` (no dot, no slash) before use.

### 1.5 Client-side path traversal (CSPT — SPA code)

User input concatenated into a **same-origin API path** that carries auth: `fetch(\`/api/orders/${params.id}\`)`, `axios.post('/api/v1/' + query.type)`. Value `../admin/deleteUser` re-targets the authenticated request (CSRF-like gadget). Report only when the value comes from URL/deeplink/postMessage **and** the request is state-changing or returns sensitive data **and** no `encodeURIComponent` / id regex is applied.

---

## Part 2 — Insecure file upload

### 2.1 Upload checklist (answer every row per upload handler)

| # | Check | Vulnerable signal | Impact if missing |
|---|-------|-------------------|-------------------|
| U1 | **Storage location** | Saved under webroot/static dir served by the app (`public/`, `static/`, `wwwroot`, `webapps/ROOT`) | Web shell → RCE (PHP/JSP/ASPX) or stored XSS |
| U2 | **Filename** | `originalname` / `getOriginalFilename()` used in the path | Path traversal overwrite (`../../app/config.js`), extension control |
| U3 | **Type validation** | Only client `Content-Type`/`mimetype`, only `<input accept>`, or extension deny-list (`.php` blocked but `.phtml`, `.php5`, `.jsp`, `.jspx`, `.aspx`, `.svg`, `.html`, `.shtml` allowed) | Executable / scriptable content |
| U4 | **Extension parsing** | `split('.')[1]` (first dot → `x.jpg.php`), case-sensitive check (`.PHP`), trailing dot/space on Windows | Double-extension bypass |
| U5 | **Content check** | No magic-byte check, or magic-byte check only (polyglot GIF89a+PHP still passes when stored as `.php`) | Polyglot |
| U6 | **Served content type** | Served inline with sniffed/user type, no `Content-Disposition: attachment`, no `X-Content-Type-Options: nosniff`, same origin as app | Stored XSS via HTML/SVG/XML on app origin → session theft / ATO |
| U7 | **Size / count limits** | multer without `limits`, Spring `max-file-size: -1`, no `MAX_CONTENT_LENGTH` | DoS (report Low unless shown to exhaust shared resource) |
| U8 | **Ownership / authz** | Upload/replace/delete keyed by user-supplied id or filename without owner check | IDOR overwrite of others' files (route to `idor-bola-audit.md`) |
| U9 | **Auth** | Upload route reachable without auth | Anonymous storage abuse / malware hosting |
| U10 | **Downstream processing** | File passed to ImageMagick/GraphicsMagick (`convert`, `gm`, `magick`), Ghostscript, `exiftool`, LibreOffice/`soffice`, `ffmpeg`, PDF parsers, XML/DOCX/XLSX parsers | RCE / SSRF / LFI / XXE via parser (see 2.3) |
| U11 | **Archive upload** | Extracted without per-entry path + symlink + size check | Zip Slip, symlink escape, zip bomb (see 2.2) |
| U12 | **Cloud storage key** | `s3.putObject({ Key: file.originalname })` / user-controlled `Key`, `ACL: 'public-read'` | Overwrite other objects, public exposure (see `cloud-storage-baas-audit.md`) |

### 2.2 Archive extraction

| Vulnerable | Safe |
|------------|------|
| Java `new File(destDir, entry.getName())` + write, no canonical check | `destFile.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator)` |
| Python `zipfile.extractall` on untrusted (pre-3.6.2 traversal; still no size cap); `tarfile.extractall()` without `filter='data'` (symlinks, absolute paths, devices) | `tarfile.extractall(filter='data')` (3.12+ / backports), per-member check |
| Node `adm-zip extractAllTo`, `unzipper.Extract`, `yauzl` writing `entry.fileName` without check; `tar.x` with `preservePaths: true` | per-entry `path.resolve` confinement; `tar` defaults strip `..` and absolute |
| Go `archive/zip`/`archive/tar` `filepath.Join(dst, f.Name)` without `filepath.IsLocal` | `filepath.IsLocal(f.Name)` + skip symlinks |
| Any extractor that **follows symlink entries** then writes later entries through them | reject `TypeSymlink`/`isSymbolicLink()` entries |
| No total uncompressed size / entry count / ratio limit | cap bytes + entries (CWE-409; Low/Medium unless shared service) |

### 2.3 Image / document processing (code patterns only — no CVE/SCA)

- `child_process.exec('convert ' + file.path …)`, `subprocess.call(f"magick {name}", shell=True)` → **command injection via filename** (route to L06 too).
- ImageMagick invoked on **untrusted** input with no restrictive `policy.xml` in repo (`<policy domain="coder" rights="none" pattern="MVG|MSL|EPHEMERAL|URL|HTTPS|TEXT|PS|EPS|PDF|XPS" />`) and no format allow-list before processing → `MSL`/`MVG`/`text:` coders allow file read/SSRF. Report only if the repo controls the ImageMagick invocation and no policy file/format pin exists (**G3** — mention policy may be in the base image as residual risk).
- Ghostscript / PDF→image on user PDFs without `-dSAFER` → file read/exec.
- `exiftool` / `ffmpeg` on user files with user-controlled **arguments** (`-o`, `-i` concat/HLS playlists → SSRF/local file read in ffmpeg).
- `sharp` / `jimp` / Pillow: **not** RCE by pattern; only flag decompression-bomb DoS when no `limitInputPixels` / `Image.MAX_IMAGE_PIXELS` override to `None`.
- SVG uploads rasterized server-side (`librsvg`, `sharp` SVG input, `cairosvg`, Batik) → `<image href="file:///etc/passwd">` / `http://169.254.169.254` SSRF/LFI unless external resources disabled.
- DOCX/XLSX/ODT parsed with XML parser → XXE (route to `xml-security-audit.md`).

---

## Detection (`rg` + Read every hit in full)

```bash
G='-g !node_modules/** -g !dist/** -g !build/** -g !vendor/** -g !**/test*/**'
# Path traversal sinks with request-derived input
rg -n "(readFile|createReadStream|sendFile|res\.download|writeFile|unlink|rename|rmSync|readFileSync)\s*\(" --glob '*.{js,ts,mjs,cjs}' $G
rg -n "\bopen\s*\(|send_file|FileResponse|os\.path\.join|shutil\.(copy|move|rmtree)|os\.remove|Path\([^)]*request" --glob '*.py' $G
rg -n "new File\s*\(|Paths\.get\s*\(|\.resolve\s*\(|Files\.(read|write|copy|delete|newInputStream)|getResource(AsStream)?\s*\(" --glob '*.{java,kt}' $G
rg -n "os\.(Open|ReadFile|Create|WriteFile|RemoveAll)|http\.ServeFile|filepath\.Join" --glob '*.go' $G
rg -n "(include|require)(_once)?\s*\(?\s*\\\$|file_get_contents|readfile|fopen|move_uploaded_file" --glob '*.php' $G
rg -n "Path\.Combine|File\.(Read|Write|Open)|PhysicalFile" --glob '*.cs' $G
# Upload handlers
rg -n "multer|originalname|busboy|formidable|express-fileupload|getOriginalFilename|MultipartFile|transferTo|request\.files|FileStorage|UploadFile|\\\$_FILES|IFormFile|FormFile\(" $G
rg -n "limits\s*:|max-file-size|MAX_CONTENT_LENGTH|maxFileSize|fileFilter|mimetype|magic|file-type|fileTypeFromBuffer" $G
# Archives
rg -n "extractall|ZipInputStream|ZipFile|getNextEntry|adm-zip|unzipper|yauzl|tar\.x|archive/(zip|tar)|preservePaths" $G
# Image / document processors
rg -n "imagemagick|\bconvert\b.*\$\{|\bmagick\b|gm\(|graphicsmagick|ghostscript|\bgs\b -|exiftool|soffice|libreoffice|ffmpeg|cairosvg|librsvg|Batik|policy\.xml|MAX_IMAGE_PIXELS|limitInputPixels" -i $G
# Client-side path traversal (SPA)
rg -n "(fetch|axios\.(get|post|put|delete|patch)|\.request)\s*\(\s*[\`'\"][^\`'\"]*/(api|v[0-9])[^\`'\"]*(\\\$\{|['\"]\s*\+)" --glob '*.{js,jsx,ts,tsx,vue}' $G
```

---

## G0–G5 gates (both parts)

- **G0:** Path/filename/archive entry/upload content is attacker-controlled (direct, second-order, or via queue) — name the source `file:line`.
- **G1:** Reaches the sink without being replaced by a server-generated name or DB-mapped id.
- **G2:** No effective confinement from 1.4 / no effective upload control for the row being reported (cite the guard read and why it fails, using 1.3).
- **G3:** No framework/infra control neutralizes it (e.g. `express.static`, `send_from_directory`, object storage with random keys served from a separate cookieless domain).
- **G4:** Concrete impact: read of secrets/config/source, overwrite of code/config, RCE via webshell/include/parser, stored XSS on app origin, or cross-tenant file access.
- **G5:** Reachable route (cite router file) and auth level.

## FP traps (→ Appendix A)

**PATH-ADJ-01:** filename is generated (`uuid`, `crypto.randomBytes`, hash) or mapped from DB id; input matches a strict no-dot/no-slash regex; effective confinement from 1.4 present on the exact path; `path.basename()` applied **and** directory is fixed (basename removes traversal — still check U3/U6 for upload); sink is build-time/CLI script not reachable from network input; test/fixture code.

**UPLOAD-ADJ-01:** files stored in object storage with server-generated keys and served from a separate cookieless domain or with `Content-Disposition: attachment` + `nosniff`; storage directory not served by any route/static mount (verify every `express.static`/nginx `location`/`static_folder`); extension **allow-list** after lowercasing on the last extension + server-generated filename; size limit missing alone on an authenticated internal admin tool (report Low or Appendix A, not High); image library usage (`sharp`, Pillow) with no shell and no user args is not RCE.

## Severity

| Outcome | Severity |
|---------|----------|
| Webshell upload to executable webroot, LFI→RCE include, archive overwrite of code, command injection via filename | Critical |
| Arbitrary file read of secrets/config, arbitrary file write/delete, stored XSS on app origin leading to session theft | High |
| Traversal limited to non-sensitive dir, CSPT to GET-only non-sensitive endpoint, SVG XSS on a sandboxed/separate domain | Medium |
| Missing size limit, zip bomb on non-shared worker | Low |

## Reporting

- **ID:** `VULN-NNN`, CWE-22/23/36/59/434/409 as applicable; one instance per sink call site.
- **Burp PoC (mandatory for HTTP):** multipart request with the bypass filename/content, e.g. `filename="../../public/shell.jsp"` or `filename="x.svg"` + `<svg onload=alert(document.domain)>`; traversal GET with `..%2f` encoding variant matching the sink's decoding.
- Archive: include a minimal description of the malicious entry name (`../../../../app/index.js`) and the extraction call `file:line`.
