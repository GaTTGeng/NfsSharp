FROM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install --yes --no-install-recommends \
    nfs-ganesha=4.3-8ubuntu1 nfs-ganesha-mem=4.3-8ubuntu1 rpcbind=1.2.6-7ubuntu2 \
    krb5-kdc krb5-admin-server krb5-user \
    && rm -rf /var/lib/apt/lists/*
COPY start.sh /usr/local/bin/kerberos-integration
COPY restart-ganesha.sh /usr/local/bin/restart-ganesha
ENTRYPOINT ["bash", "/usr/local/bin/kerberos-integration"]
