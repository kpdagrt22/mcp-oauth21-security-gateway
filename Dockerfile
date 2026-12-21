FROM golang:1.27.5-bookworm AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/gateway \
    ./cmd/gateway

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=build /out/gateway /app/gateway
COPY --from=build /src/configs/policy.example.json /app/configs/policy.example.json

USER 65532:65532
EXPOSE 8080 9090

ENTRYPOINT ["/app/gateway"]
