# libaws Compatibility

`libaws` is a Bazel module whose published module graph has only a `rules_cc`
dependency. Consumers provide the C libraries and pass their targets to the
`libaws_cc_library` macro:

```starlark
load("@libaws//:libaws.bzl", "libaws_cc_library")

libaws_cc_library(
    name = "libaws_c",
    curl = "@curl//:curl",
    yyjson = "@yyjson//:yyjson",
)
```

## Tested consumer-provided dependencies

| Dependency | Tested version | Role |
| --- | --- | --- |
| libcurl | 8.23.0 | HTTP transport; TLS backend comes from the consumer's curl target |
| yyjson | 0.13.0 | JSON parsing for responses, SSM bodies, and IMDSv2 |
| mbedTLS (via libcurl) | 4.1.1 | Example consumer TLS backend; not a direct libaws dependency |

The compatible fixture workspace in `/tmp/libaws-fixture` pins these versions
for integration testing. libaws itself declares no curl, mbedTLS, yyjson,
http_archive, module-extension, or Rust rules dependency.

## Rust layer

The Rust wrapper is a source-only wrapper over the C API covering the context,
credential/signing/crypto helpers, and the EC2, SSM, and CloudFront invalidation
clients. A consumer Rust rule compiles it directly:

```starlark
rust_library(
    name = "libaws_rs",
    srcs = ["@libaws//:rust_srcs"],
    crate_name = "libaws",
    deps = [":libaws_c"],
)
```

libaws does not require `rules_rs` in its own `MODULE.bazel`.
