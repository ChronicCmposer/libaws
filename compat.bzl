"""Dependency compatibility notes for libaws consumers.

libaws's published MODULE.bazel does not pin C dependencies. Consumers provide
libcurl and yyjson targets and pass them to libaws_cc_library(). The TLS backend
comes from the consumer's curl target (for example mbedTLS); libaws has no
direct mbedTLS dependency.
"""

LIBAWS_TESTED_CURL_VERSION = "8.23.0"
LIBAWS_TESTED_YYJSON_VERSION = "0.13.0"
LIBAWS_TESTED_MBEDTLS_BACKEND_VERSION = "4.1.1"
