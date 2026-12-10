# Independent ed3k peer on libssl. Base image pinned by digest (VERSIONS.md).
# Build context: this directory.
#   docker build -t ed3k-openssl ed3k/interop/openssl
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

# OpenSSL must be >= 3.5 (raw public key APIs; X25519MLKEM768 default group that we turn off).
RUN apk add --no-cache build-base 'openssl-dev=~3.5' 'openssl=~3.5' \
 && openssl version | tee /openssl-version \
 && openssl version | grep -q '^OpenSSL 3\.[5-9]'

COPY rpkpeer.c /src/rpkpeer.c
RUN gcc -std=gnu11 -O2 -Wall -Wextra -o /usr/local/bin/rpkpeer /src/rpkpeer.c -lssl -lcrypto

ENTRYPOINT ["/usr/local/bin/rpkpeer"]
