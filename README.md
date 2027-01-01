# libaws

Small dependency-injected AWS client library used by `stackctl` and
`strimserver`. It provides SigV4 signing, a libcurl HTTP transport with bounded
retries, credential providers (static, profile, IMDSv2), and typed clients for
EC2, S3, SSM, IAM, CloudFormation, CloudFront invalidation, and IMDSv2
identity lookup. The C layer is
C23/gnu23; a thin `std`-only Rust wrapper lives under `core/rust/src/lib.rs`.

## No vendored C or Rust dependencies

`libaws` ships source only. Its `MODULE.bazel` has exactly two direct module
dependencies, `rules_cc` and `platforms`. It does **not** declare `curl`,
`mbedtls`, `yyjson`, `rules_rs`, or any Go/Rust lint-tool module dependency.
Consumers supply libcurl and yyjson targets and pass them to
`libaws_cc_library`. See `COMPATIBILITY.md` for tested versions.

## Consumer usage

### C

```starlark
load("@libaws//:libaws.bzl", "libaws_cc_library")

libaws_cc_library(
    name = "libaws_c",
    curl = "@curl//:curl",
    yyjson = "@yyjson//:yyjson",
)
```

`libaws_cc_library` compiles `core/c/src/**/*.c`, exposes the public headers
under `core/c/include`, and links the caller's `@curl`/`@yyjson` targets. The
TLS backend is whatever the consumer's curl target uses (for example mbedTLS).

### Rust wrapper

```starlark
load("@rules_rs//rs:rust_library.bzl", "rust_library")

rust_library(
    name = "libaws_rs",
    srcs = ["@libaws//:rust_srcs"],
    crate_name = "libaws",
    edition = "2024",
    deps = [":libaws_c"],
)
```

The wrapper is FFI over the C API and has no external crate dependencies.

### Consumer pin / module-extension pattern

Consumers do not `bazel_dep` on `libaws`. They pin the release archive with a
JSON file and fetch it through a module extension. See
`stackctl/third_party/libaws/` and `strimserver/third_party/libaws/` for the
working implementations. The pin records the archive URL, SHA-256, and strip
prefix; the extension renders the root `BUILD.bazel` and instantiates
`libaws_cc_library` with the consumer's `@curl` and `@yyjson` targets.

Example pin using GitHub's auto-generated source archive for a pinned commit
(no separate release asset upload is required):

```json
{
  "name": "libaws",
  "version": "0.1.4",
  "upstream": "https://github.com/ChronicCmposer/libaws/archive/<commit-sha>.tar.gz",
  "sha256": "<archive sha256>",
  "asset": "libaws-0.1.4.tar.gz",
  "source_only": true,
  "strip_prefix": "libaws-<commit-sha>"
}
```

For a local offline staging build, `upstream` may be a marked temporary
`file:///` archive with `"temporary_local_pin": true`. For a published source
tag/commit archive, remove `temporary_local_pin`/`pin_note`, update `sha256`,
and set `strip_prefix` to the archive's top-level directory (`libaws-<ref>`).
The extension rejects `file:///` URLs unless `temporary_local_pin` is `true`.

## Credential providers and IMDSv2

`libaws_credential_provider` is a vtable injected through
`libaws_ctx_config.provider`. Built-in providers:

- `libaws_credential_provider_static(...)` — caller-provided keys and optional
  session token/expiry.
- `libaws_credential_provider_profile(...)` — reads an AWS credentials profile.
- `libaws_credential_provider_imdsv2(...)` — IMDSv2 token + instance-role
  credentials.

IMDSv2 identity helpers (`libaws_imdsv2_get_instance_id`,
`libaws_imdsv2_get_region`) issue `PUT /latest/api/token` then the metadata GET
with the token header. The curl transport is initialized lazily on first use by
both signed requests (`libaws_request`) and raw requests including IMDS
(`libaws_http_send_raw`), so a fresh context can call the IMDSv2 helpers
directly. Tests can inject a fake HTTP transport with
`libaws_ctx_set_http_transport` or `libaws_ctx_set_request_transport`.

## SSM Parameter Store

`libaws_ssm_client_init` binds a client to a region. `libaws_ssm_get_parameter`
reads a parameter with optional decryption; `libaws_ssm_put_parameter` writes a
`String`, `StringList`, or `SecureString` value with explicit overwrite control
and returns the new version and tier. The Rust wrapper exposes
`SsmClient::get_parameter` and `SsmClient::put_parameter`.

## CloudFront invalidations

`libaws_cloudfront_client_init` creates a client bound to an `aws_ctx` for the
global CloudFront control plane (`cloudfront.amazonaws.com`, SigV4 region
`us-east-1`). It exposes `libaws_cloudfront_create_invalidation`,
`libaws_cloudfront_get_invalidation`, and
`libaws_cloudfront_wait_for_invalidation` (bounded polling until `Completed`,
honoring the context abort hook). `CreateInvalidation` sends a signed
`POST /2020-05-31/distribution/<id>/invalidation` with an `InvalidationBatch`
XML body (`Paths` + `CallerReference`); `GetInvalidation` reads the current
status. The Rust wrapper exposes the same API as `CloudFrontClient` and
`CloudFrontInvalidation`.

## Error and return model

Functions return `0` on success or an errno-style positive code (`EINVAL`,
`ENOMEM`, `EACCES` for authorization, `EIO`, `ETIMEDOUT`, ...). AWS API calls
return the parsed error envelope through `libaws_aws_error`
(`http_status`, `code`, `message`, `request_id`). An HTTP response, including a
final 4xx/5xx, is a transport success; callers inspect the status and error
envelope. Retries are bounded and cover 5xx, 429, and transient transport
errors.

IMDSv2 and dry-run termination example (C API / Rust wrapper):

```rust
let provider = libaws::Provider::imdsv2(None)?;
let ctx = libaws::Context::new(libaws::ContextConfig::new().provider(provider))?;
let instance_id = ctx.imdsv2_instance_id()?;
let region = ctx.imdsv2_region()?;
let ec2 = libaws::Ec2Client::new(&ctx, &region)?;
ec2.terminate_instances_dry_run(&[instance_id.as_str()])?;
```

`terminate_instances_dry_run` returns success only for AWS's
`DryRunOperation` error envelope; it never interprets it as a real termination
and never issues a live `TerminateInstances` call. Real termination uses
`terminate_instances` with explicit instance IDs.

## Release history

- `v0.1.5` — patch release: adds the SSM `PutParameter` C API (`libaws_ssm_put_parameter`) and `SsmClient::put_parameter` Rust wrapper with SecureString, overwrite, result, and error decoding.
- `v0.1.4` — patch release: adds the CloudFront invalidation C client (`libaws/cloudfront.h`) and `CloudFrontClient` Rust wrapper for `CreateInvalidation`, `GetInvalidation`, and bounded completion polling.
- `v0.1.3` — patch release: diagnostic logging for libcurl transport/CA configuration, TLS errors, retry decisions, SigV4 stages, IMDS credentials, and EC2 DryRun failures; logs remain secret-redacted.
- `v0.1.2` — patch release: dynamic SigV4 canonical/string-to-sign/scope buffers so long session tokens and headers are no longer capped at 1024 bytes; adds 1340-byte and 4096-byte synthetic-token and end-to-end request regression tests.
- `v0.1.1` — patch release: documents source-archive pinning; refreshes linter pins and release metadata.
- `v0.1.0` — initial release.

## Archive layout and release procedure

The release archive sits at the repository root (no top-level wrapper
directory, `strip_prefix` empty):

- `BUILD.bazel`, `MODULE.bazel`, `libaws.bzl`, `compat.bzl`,
  `COMPATIBILITY.md`, `VERSION`, `README.md`, `.gitignore`
- `core/c/**` and `core/rust/**`
- dev-only lint integration: `third_party/linters/**` and `tools/lint/**`
  (kept so the source tree is a self-consistent Bazel module; consumers using
  the pin extension only build `core/**` and `libaws.bzl`)

Build outputs, `.git`, and `MODULE.bazel.lock` are excluded.

1. Commit all source/documentation changes on a clean tree.
2. Create an annotated `vX.Y.Z` tag matching `VERSION` on the release commit
   (locally for verification; push/publish only with configured credentials).
3. Produce and checksum the archive:
   ```sh
   tools/release.sh dist
   ```
   The script requires a clean tree and a single annotated `vX.Y.Z` tag on
   `HEAD`, creates `dist/libaws-vX.Y.Z.tar.gz` (or the established
   `/var/lib/opencode/dev/libaws-<version>.tar.gz` path via the script
   output), and prints its SHA-256.
4. Verify the archive contains no build outputs/secrets and that the SHA-256
   matches the consumer pins. Publish the archive to the configured release
   channel and replace each consumer pin's URL/SHA-256 with the verified
   published values.
