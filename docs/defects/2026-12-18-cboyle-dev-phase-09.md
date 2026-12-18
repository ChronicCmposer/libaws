# Defect log — cboyle.dev plan phase 09 (libaws CloudFront client)

- Date: 2026-12-18
- Repo: /var/lib/opencode/dev/libaws @ 7a8a32e (base; phase 09 changes committed on top)
- Scope: `core/c/include/libaws/cloudfront.h`, `core/c/include/libaws/internal/cloudfront_internal.h`, `core/c/src/cloudfront.c`, `core/c/tests/cloudfront_test.c`, `core/rust/src/lib.rs`, `VERSION`, `MODULE.bazel`, `README.md`, `COMPATIBILITY.md`
- Tests: `bazel test //tests:cloudfront_test //tests:libaws_rust_test --test_output=all` (PASS, 132 C checks + 7 Rust tests); `bazel test //tests:all` (PASS, 13/13); `bazel build //...` in libaws (PASS); `bazel query 'tests(//core/...)'` (empty — tests are built by the consumer fixture workspace).

| ID | Category | Severity | Location | Description | Resolution |
| --- | --- | --- | --- | --- | --- |
| D-09-01 | Process/Usability | Low | `core/c/src/cloudfront.c` (XML escaper) | An unused local (`hex`) in `builder_append_escaped` would have failed the fixture's `-Wall -Wextra -Werror` build. | Fixed in this phase (removed before running tests). |

## Self-review notes

- Request shape verified by unit tests: service `cloudfront`, SigV4 region `us-east-1`, host `cloudfront.amazonaws.com`, `POST /2020-05-31/distribution/<id>/invalidation` with `InvalidationBatch` XML (`Paths` + `CallerReference`) and `GetInvalidation` GET path; XML escaping for paths and caller reference covered.
- Error envelope parsing uses `libaws_resp_error_info`; stderr includes the AWS code/message and `NoSuchDistribution`/`NoSuchInvalidation` map to `ENOENT`, auth errors to `EACCES`, other API errors to `LIBAWS_CLOUDFRONT_ERR_AWS_API` (121).
- Rust wrapper is `std`-only FFI; C/Rust struct layouts match and fake-transport Rust tests cover create/get/wait/timeout/error/validation paths.
- BUILD coverage relies on existing root globs (`core/c/src/**/*.c`, `core/c/include/libaws/**/*.h`, `core/rust/src/**/*.rs`) and `core/c/tests:*.c` exports, so `cloudfront.c`, its headers, the wrapper, and the new test are included without BUILD edits.
