FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/spoolctl ./cmd/spoolctl

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/spoolctl"
LABEL org.opencontainers.image.description="SpoolHook webhook queue manager, behind-NAT long-poll pull worker, DLQ replay & MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/spoolctl"
COPY --from=builder /out/spoolctl /usr/local/bin/spoolctl
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/spoolctl", "mcp"]
