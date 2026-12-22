FROM alpine:3.22
RUN apk add --no-cache iptables iproute2 procps && addgroup -g 1001 net && adduser -D -H -u 1001 -G net net && adduser -D -H -u 1002 app && addgroup app net
COPY wireping server inside.sh /usr/local/bin/
ENTRYPOINT ["inside.sh"]
