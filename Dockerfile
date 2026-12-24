FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=0.2.4
ARG COMMIT=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/edifactlint ./cmd/edifactlint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/edifactlint"
LABEL org.opencontainers.image.description="UN/EDIFACT & SMDG container EDI linter, ISO 6346 container check & MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/edifactlint"
COPY --from=builder /out/edifactlint /usr/local/bin/edifactlint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/edifactlint", "mcp"]
