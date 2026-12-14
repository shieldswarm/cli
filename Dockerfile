# syntax=docker/dockerfile:1

FROM golang:1.27.5 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w -X github.com/shieldswarm/cli/internal/version.Version=${VERSION} -X github.com/shieldswarm/cli/internal/version.Commit=${COMMIT} -X github.com/shieldswarm/cli/internal/version.Date=${DATE}" \
    -o /out/shieldswarm \
    ./cmd/shieldswarm

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/shieldswarm /usr/local/bin/shieldswarm
ENTRYPOINT ["/usr/local/bin/shieldswarm"]
