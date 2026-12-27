# For the demo and the load test only: the gateway, the mock MCP upstream, and the program
# that calls them.
# The deployable image is built from the Dockerfile in the repository root.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/gateway ./cmd/dev-upstream ./cmd/demo ./cmd/loadtest

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
WORKDIR /app
COPY --from=build /out/ /app/
COPY --from=build /src/configs/policy.example.json /app/configs/policy.example.json
USER 65532:65532
