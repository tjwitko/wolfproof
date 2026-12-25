# syntax=docker/dockerfile:1
#
# The image `wolfproof sandbox` runs the gate in (docs/sandbox.md). Built here, from this repository:
#
#   docker build -t wolfproof-sandbox:<version> -f sandbox/Dockerfile .
#
# Nothing is published. The scanners are the versions .github/actions/control-tooling installs, which
# measured corpus/manifest.json, plus one Go for the Go build, which outside the sandbox runs in a
# golang container. Every download is checked against the SHA-256 here, taken from the publisher's own
# checksum file; the Python tools install with --require-hashes from sandbox/requirements/; and apt
# reads the Debian archive as it was on the base image's date, so a rebuild gets the same packages.
#
# Bumping a version here goes with the same bump in control-tooling and a re-derived corpus.

ARG DEBIAN=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

FROM ${DEBIAN} AS base
# The archive on 2026-12-18, the base image's build date. Check-Valid-Until is off because a
# snapshot's Release files are past their dates by design; their signatures are still checked.
RUN printf '%s\n' \
      'Types: deb' \
      'URIs: http://snapshot.debian.org/archive/debian/20261218T000000Z' \
      'Suites: trixie trixie-updates' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      'Check-Valid-Until: no' \
      '' \
      'Types: deb' \
      'URIs: http://snapshot.debian.org/archive/debian-security/20261218T000000Z' \
      'Suites: trixie-security' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

# --- downloads, each checked ------------------------------------------------------------------------
FROM base AS fetch
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*
# get <url> <sha256> <file>: the download, kept only when it matches.
RUN printf '%s\n' '#!/bin/sh' 'set -eu' \
      'curl -fsSL --proto =https --retry 3 -o "$3" "$1"' \
      'echo "$2  $3" | sha256sum -c -' > /usr/local/bin/get \
 && chmod +x /usr/local/bin/get
WORKDIR /fetch
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) node_arch=x64;   node_sha=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17 ;; \
      arm64) node_arch=arm64; node_sha=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31 ;; \
      *) echo "no Node for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    get "https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-$node_arch.tar.xz" "$node_sha" node.tar.xz; \
    mkdir /opt/node && tar -xJf node.tar.xz -C /opt/node --strip-components=1
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) go_sha=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;; \
      arm64) go_sha=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;; \
      *) echo "no Go for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    get "https://go.dev/dl/go1.27.5.linux-$TARGETARCH.tar.gz" "$go_sha" go.tar.gz; \
    tar -xzf go.tar.gz -C /opt
RUN set -eu; mkdir /opt/bin; \
    case "$TARGETARCH" in \
      amd64) tf_sha=d25ce7b6902013ad905db3d2eab0be4cd905887fe88b81a6171b8d5503c31f3d; \
             gl_arch=x64;   gl_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
             osv_sha=15314940c10d26af9c6649f150b8a47c1262e8fc7e17b1d1029b0e479e8ed8a0 ;; \
      arm64) tf_sha=8891e9dcedc9e3b8950bc6af9d4d8af1f4cfade3062f53b9dc403a89f6ce8c9c; \
             gl_arch=arm64; gl_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
             osv_sha=44e580752910f0ff36ec99aff59af20f65df1e859aa31e5605a8f0d055b496e9 ;; \
      *) echo "no scanners for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    get "https://releases.hashicorp.com/terraform/1.15.8/terraform_1.15.8_linux_$TARGETARCH.zip" "$tf_sha" terraform.zip; \
    unzip -q terraform.zip terraform -d /opt/bin; \
    get "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_$gl_arch.tar.gz" "$gl_sha" gitleaks.tar.gz; \
    tar -xzf gitleaks.tar.gz -C /opt/bin gitleaks; \
    get "https://github.com/google/osv-scanner/releases/download/v2.4.0/osv-scanner_linux_$TARGETARCH" "$osv_sha" /opt/bin/osv-scanner; \
    chmod 755 /opt/bin/terraform /opt/bin/gitleaks /opt/bin/osv-scanner

# --- the Python tools, each in its own environment ---------------------------------------------------
FROM base AS python
COPY sandbox/requirements/ /requirements/
RUN set -eu; for tool in checkov semgrep ruff pytest; do \
      python3 -m venv "/opt/venvs/$tool"; \
      "/opt/venvs/$tool/bin/pip" install --quiet --no-cache-dir --disable-pip-version-check \
        --require-hashes --only-binary :all: --no-deps -r "/requirements/$tool.txt"; \
    done

# --- wolfproof and its four controls -----------------------------------------------------------------
FROM base AS app
COPY --from=fetch /opt/node /opt/node
ENV PATH=/opt/node/bin:$PATH
WORKDIR /opt/wolfproof
COPY package.json package-lock.json ./
# The lock pins the controls by commit; --ignore-scripts, since nothing here needs to run at install.
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund
COPY bin/ bin/
COPY lib/ lib/
COPY agent/ agent/
COPY templates/ templates/
COPY sandbox/entrypoint.sh sandbox/entrypoint.sh

# --- the image -----------------------------------------------------------------------------------------
FROM base
COPY --from=fetch /opt/node /opt/node
COPY --from=fetch /opt/go /opt/go
COPY --from=fetch /opt/bin/ /usr/local/bin/
COPY --from=python /opt/venvs /opt/venvs
COPY --from=app /opt/wolfproof /opt/wolfproof
# pytest's environment first: the gate runs a Python suite with `python3 -m pytest`, so the python3 it
# finds has to be the one pytest is installed in. The other tools are scripts tied to their own.
ENV PATH=/opt/venvs/pytest/bin:/opt/venvs/checkov/bin:/opt/venvs/semgrep/bin:/opt/venvs/ruff/bin:/opt/go/bin:/opt/node/bin:/usr/local/bin:/usr/bin:/bin \
    WOLFPROOF_SANDBOX=1 \
    GOTOOLCHAIN=local \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    SEMGREP_SEND_METRICS=off \
    CHECKPOINT_DISABLE=1
# What tells the gate that this is the image, and that its Go may build the project (lib/gate-core.mjs,
# SANDBOX_MARKER). A file, since a variable can be set anywhere.
RUN : > /etc/wolfproof-sandbox-image
# The container runs as whoever runs wolfproof sandbox, an ID with no account here, and what looks its
# own user up (os.userInfo(), getpass, whoami) fails without one. The root file system is read-only, so
# the account files are links to where the entrypoint writes them: the image's own, and that user.
RUN set -eu; for f in passwd group; do mv "/etc/$f" "/etc/$f.image"; ln -s "/run/wolfproof/$f" "/etc/$f"; done
USER 10001:10001
WORKDIR /tmp
ENTRYPOINT ["/opt/wolfproof/sandbox/entrypoint.sh"]
