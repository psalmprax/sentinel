# PgBouncer 1.22 from the Ubuntu 24.04 archive (the version verified in docs/PERFORMANCE.md; 1.21+ is needed for
# max_prepared_statements in infra/k8s/pgbouncer.yaml), run as the unprivileged postgres user.
# docker build -t sentinel-registry.local/pgbouncer:1.22 infra/pgbouncer
FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends pgbouncer ca-certificates \
 && rm -rf /var/lib/apt/lists/*
USER postgres
EXPOSE 6432
ENTRYPOINT ["pgbouncer", "/etc/pgbouncer/pgbouncer.ini"]
