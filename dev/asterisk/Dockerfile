FROM ubuntu:26.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends asterisk && rm -rf /var/lib/apt/lists/* && install -d -o asterisk -g asterisk /run/asterisk
RUN rm -f /etc/asterisk/users.conf
COPY *.conf /etc/asterisk/
USER asterisk
ENTRYPOINT ["/usr/sbin/asterisk","-f","-C","/etc/asterisk/asterisk.conf"]
