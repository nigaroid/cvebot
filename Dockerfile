FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN rm -f *_test.go
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /cvebot .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=build /cvebot /usr/local/bin/cvebot
VOLUME /app/data
ENTRYPOINT ["cvebot"]
