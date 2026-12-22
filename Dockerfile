# One program, no shell and no other files that could be run. The default user
# runs a node. A cluster also needs the private network, as a second container
# with the user wireping-net: see compose.yaml.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY scripts/licenses.sh scripts/
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /image/usr/local/bin/wireping ./cmd/wireping
RUN ./scripts/licenses.sh $TARGETOS $TARGETARCH > /image/THIRD_PARTY_LICENSES.txt

# The same users and directories that deploy/install.sh creates. New volumes
# take over the owner and mode of the directory they are mounted on.
RUN set -eu; cd /image; \
	mkdir -p etc/ssl/certs; \
	cp /etc/ssl/certs/ca-certificates.crt etc/ssl/certs/; \
	printf '%s\n' 'wireping:x:10001:10001::/nonexistent:/sbin/nologin' 'wireping-net:x:10002:10002::/nonexistent:/sbin/nologin' > etc/passwd; \
	printf '%s\n' 'wireping:x:10001:' 'wireping-net:x:10002:wireping' > etc/group; \
	install -d -m 1777 tmp; \
	install -d -o 10001 -g 10001 -m 700 var/lib/wireping; \
	install -d -o 10002 -g 10002 -m 700 var/lib/wireping-net; \
	install -d -o 10002 -g 10002 -m 750 run/wireping-net

FROM scratch
COPY --from=build /image /
COPY LICENSE /
ENV WIREPING_DATA=/var/lib/wireping
USER wireping
ENTRYPOINT ["/usr/local/bin/wireping"]
CMD ["run"]
