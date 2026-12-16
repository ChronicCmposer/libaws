"""Consumer helper for building libaws's C layer with caller-supplied deps."""

load("@rules_cc//cc:defs.bzl", "cc_library")

def libaws_cc_library(name, *, curl, yyjson, copts = [], **kwargs):
    """Create the static libaws C library using caller-provided deps.

    `curl` and `yyjson` are the consumer's targets (for example @curl//:curl
    and @yyjson//:yyjson). Labels for libaws's own sources resolve to the
    libaws repository, not the caller's package.
    """
    cc_library(
        name = name,
        srcs = [Label("//:c_srcs")],
        deps = [
            Label("//:c_includes"),
            curl,
            yyjson,
        ],
        copts = [
            "-std=gnu23",
            "-ffunction-sections",
            "-fdata-sections",
        ] + copts,
        linkstatic = True,
        **kwargs
    )
