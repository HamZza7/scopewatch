# ASM evidence-gated LLM annotator: stdlib-only Python service, no network
# access (network_mode: none at the Compose level). Any outbound LLM call
# must go through the Go egress broker over a separate AF_UNIX socket; this
# image never gets a network namespace to call out directly. Talks to the
# core over the shared /run/asm AF_UNIX socket volume only.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY services/llm-annotator/llm_annotator ./llm_annotator

# Same fixed non-root identity as every other service image (10001:10001),
# so the /run/asm socket volume has one consistent owner across containers.
USER 10001:10001

ENTRYPOINT ["python3", "-m", "llm_annotator.server"]
CMD ["--socket", "/run/asm/annotator.sock"]
