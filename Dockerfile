FROM golang:1.26.12-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/

ARG RASADIX_EDITION=events
ARG RASADIX_VERSION=1.3.0-rasadix.dev
# The web installer always distributes a Windows agent, including on ARM hosts.
RUN --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    case "$RASADIX_EDITION" in \
      standard) tags=standard ;; \
      events) tags=securityevents ;; \
      *) echo 'RASADIX_EDITION must be standard or events' >&2; exit 1 ;; \
    esac; \
    case "$RASADIX_VERSION" in *[!0-9A-Za-z.+-]*) exit 1 ;; esac; \
    printf '%s\n' "$RASADIX_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$'; \
    flags="-s -w -X rasadix/internal/version.Value=$RASADIX_VERSION"; \
    GOOS=windows GOARCH=amd64 go build -trimpath -tags="$tags" -ldflags="$flags" -o internal/agentbin/bin/agent.exe ./cmd/agent; \
    go build -trimpath -tags="$tags" -ldflags="$flags" -o /out/rasadix ./cmd/rasadix; \
    test "$(/out/rasadix -edition)" = "$RASADIX_EDITION"; \
    test "$(/out/rasadix -embedded-agent-edition)" = "$RASADIX_EDITION"

FROM alpine:3.22
RUN addgroup -S -g 10001 rasadix && adduser -S -D -H -u 10001 -G rasadix rasadix \
    && mkdir /data && chown rasadix:rasadix /data && chmod 0700 /data
COPY --from=build /out/rasadix /usr/local/bin/rasadix
ENV NETADMIN_DATA_DIR=/data NETADMIN_ADDR=0.0.0.0:8765 NETADMIN_NO_BROWSER=1 RASADIX_SERVICE=1
USER 10001:10001
WORKDIR /data
EXPOSE 8765
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=4 CMD ["rasadix", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/rasadix"]
