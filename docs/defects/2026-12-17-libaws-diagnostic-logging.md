# Defect Log — libaws diagnostic logging (2026-12-17)

Scope: review of diagnostic-logging changes on libaws `0.1.2` (base `d98dd91`).
Repository has no prior defect-log convention; this dated log is the established
record for this change. Severity vocabulary used: `cleanup-low`,
`cleanup-medium`, `cleanup-high`, `bug-low`, `bug-medium`, `bug-high`,
`security-low`, `security-medium`, `security-high`.

| ID | Classification | Severity | Location | Status | Disposition |
| --- | --- | --- | --- | --- | --- |
| LIB-2026-12-17-01 | cleanup | cleanup-low | `core/c/src/http.c` / `libaws_curl_transport` | open | pre-existing, out of scope |
| LIB-2026-12-17-02 | bug | bug-high | strimserver container image / deployment | open | pre-existing, out of scope follow-up |
| LIB-2026-12-17-03 | cleanup | cleanup-medium | `tools/lint/*:no_comments` gate | open | pre-existing, out of scope |
| LIB-2026-12-17-04 | bug | bug-low | `core/c/src/resp.c` / `libaws_resp_error_info` | open | pre-existing, out of scope follow-up |

## LIB-2026-12-17-01 — curl_slist leak on partial append failure

- Classification: cleanup
- Location: `core/c/src/http.c`, `libaws_curl_transport` (header list setup)
- Severity: cleanup-low
- Description: If `curl_slist_append` succeeds for earlier headers and later
  returns NULL, the function returns `ENOMEM` without freeing the already
  allocated `curl_slist`.
- Evidence: pre-existing loop
  `headers = curl_slist_append(headers, attempt->headers[i]); if (headers == NULL) return ENOMEM;`
  has no `curl_slist_free_all` before return.
- Suggested fix: call `curl_slist_free_all(headers)` before returning `ENOMEM`.
- Disposition: not changed; this change is logging-only and must preserve
  unrelated behavior.
- Status: open

## LIB-2026-12-17-02 — strimserver image lacks CA certificate bundle

- Classification: bug
- Location: strimserver scratch image / deployment configuration (not libaws source)
- Severity: bug-high
- Description: The production image has no readable CA bundle at libcurl's
  compiled default `/etc/ssl/certs/ca-certificates.crt`. libcurl TLS
  verification fails; libaws maps the transport failure to `EIO (5)`, which
  previously produced zeroed AWS error diagnostics.
- Evidence: local TLS harness with `ca_bundle_path=/nonexistent/ca-bundle.crt`
  against a local TLS listener produced
  `curl_code=77`, `curl_error="Problem with the SSL CA cert (path? access rights?)"`,
  `rc=EIO(5)`, `ca_bundle_exists=0`, and preflight-style
  `request failed ... response_status=none rc=5`. The new logs make this cause
  visible; the underlying missing CA file remains.
- Suggested fix: install `ca-certificates` (or mount a read-only CA bundle) in
  the strimserver image and/or set `libaws_ctx_config.ca_bundle_path` to the
  readable bundle path.
- Disposition: out of scope for the libaws logging change; report as follow-up.
- Status: open

## LIB-2026-12-17-03 — repository `no_comments` lint targets fail on all files

- Classification: cleanup
- Location: `tools/lint/c/BUILD.bazel`, `tools/lint/rust/BUILD.bazel`,
  `tools/lint/starlark/BUILD.bazel`
- Severity: cleanup-medium
- Description: `bazel test //...` in the libaws repo fails all three
  `no_comments` targets because every existing source/header file contains
  comments (36 C files reported), unrelated to this change.
- Evidence: `core/c/include/libaws/aws.h:1:1: comments are not allowed` and all
  other tracked C sources/headers; same gate failures in the C/Rust/Starlark
  targets.
- Suggested fix: align the lint gate with the repository's documented comment
  policy, or scope the gate to the intended files/fixture.
- Disposition: pre-existing infrastructure/lint mismatch; not changed.
- Status: open

## LIB-2026-12-17-04 — DryRun request ID only read from response headers

- Classification: bug
- Location: `core/c/src/resp.c`, `libaws_resp_error_info`
- Severity: bug-low
- Description: `libaws_resp_error_info` populates `request_id` only from
  `x-amzn-RequestId` / `x-amz-request-id` headers; a response that carries
  `<RequestID>` in the XML body (as in fixture DryRun responses) logs
  `request_id=none`.
- Evidence: `test_terminate_dry_run` fixture body includes
  `<RequestID>req-dry-1</RequestID>` with no header; new confirmation log shows
  `request_id=none` while `UnauthorizedOperation` with header shows
  `request_id=req-dry-2`.
- Suggested fix: add a bounded XML/JSON `RequestID`/`requestId` fallback in
  `libaws_resp_error_info` if public API behavior may change is acceptable; keep
  header precedence.
- Disposition: out of scope (would alter structured error output beyond
  logging-only change); report as follow-up.
- Status: open

## In-scope review result

No in-scope defects remain in the diagnostic-logging diff after review and
tests. Log redaction checks found no secret access keys, secret access keys,
session tokens, Authorization signatures, or full response bodies in emitted
test logs; the bounded DryRun `body_prefix` test confirms truncation and
sanitization.
