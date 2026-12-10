# Shared image for the gateway and the two plain backend stations.
# Build context is the workspace root (parent of both ftpswitch/ and the
# pyftpdlib source checkout), so both trees can be copied in.
FROM python:3.11-slim

WORKDIR /opt

# pyftpdlib source and the ftpswitch project live side by side in the
# build context.
COPY pyftpdlib /opt/pyftpdlib
COPY ftpswitch/ftpswitch /opt/ftpswitch/ftpswitch

ENV PYTHONPATH=/opt/ftpswitch:/opt/pyftpdlib
ENV PYTHONUNBUFFERED=1

# Gateway control/data and admin, plus the backend control ports.
EXPOSE 2121 21100-21200 8021 2101 2102 20100-20200

# Default command runs the gateway; compose overrides it for backends.
CMD ["python", "-I", "/opt/ftpswitch/ftpswitch/server.py", "/etc/ftpswitch/gateway.json"]
