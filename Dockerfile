# Second Desk Provenance, provenance engine (stdio)
# The server is Python standard library only, so there is nothing to
# install: no pip step, no requirements file.
FROM python:3.12-slim

WORKDIR /app

COPY . .

ENV PYTHONPATH=/app/server/src

# No key is baked into this image. Attestation signs with the key
# the operator supplies at run time through the
# PROVENANCE_SIGNING_KEY environment variable; verification needs
# no secret at all. The chain and roots, when used, are paths the
# operator mounts through PROVENANCE_CHAIN and PROVENANCE_ROOTS.

# stdio is the server default, as in the README run command.
CMD ["python3", "-m", "provenance"]
