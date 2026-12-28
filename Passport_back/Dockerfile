FROM golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY backend/go.mod backend/go.sum ./
RUN --mount=type=cache,id=zenit-id-go-mod,target=/go/pkg/mod go mod download
COPY backend/cmd/ cmd/
COPY backend/db/ db/
COPY backend/migrations/ migrations/
RUN --mount=type=cache,id=zenit-id-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=zenit-id-go-build,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -buildvcs=false -o /out/zenit-id ./cmd/id
FROM scratch
COPY --from=build /out/zenit-id /zenit-id
COPY backend/web/native /app/native
ENV ZENIT_ID_WEB_TEMPLATES=/app/native
USER 65532:65532
EXPOSE 18080
ENTRYPOINT ["/zenit-id"]
