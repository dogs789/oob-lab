FROM alpine:3.20
RUN apk add --no-cache tcpdump
# Runs inside the web server's network namespace (see compose) so it sees exactly
# what leaves the web server. Captures only traffic to/from the OOB listener.
ENTRYPOINT ["sh", "-c", "tcpdump -n -l -i any host ${LISTENER_IP:-172.28.0.10} -w /data/egress.pcap -U & tcpdump -n -l -i any host ${LISTENER_IP:-172.28.0.10}"]
