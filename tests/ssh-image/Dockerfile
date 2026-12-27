FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client openssh-server ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -d /var/lib/efferian-test -s /bin/sh efferian-test \
    && usermod -p '*' efferian-test \
    && mkdir -p /run/sshd \
    && ssh -V \
    && (sshd -V 2>&1 || true) | grep -F OpenSSH_ \
    && command -v ssh-keygen \
    && python3 -c 'import http.server, sqlite3'

USER efferian-test
