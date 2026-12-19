FROM postgres:17-alpine

RUN apk add --no-cache age rclone tzdata

COPY backup.sh run-daily.sh /usr/local/bin/
RUN chmod 0755 /usr/local/bin/backup.sh /usr/local/bin/run-daily.sh

# The postgres image's entrypoint would start a server; this container only schedules dumps.
ENTRYPOINT []
USER postgres
CMD ["run-daily.sh"]
