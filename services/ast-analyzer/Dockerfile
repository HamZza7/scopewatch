# ASM AST/source-map analyzer: stdlib-only Python service, no network access
# (network_mode: none at the Compose level). Talks to the core over the
# shared /run/asm AF_UNIX socket volume only.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY services/ast-analyzer/ast_analyzer ./ast_analyzer

# Same fixed non-root identity as every other service image (10001:10001),
# so the /run/asm socket volume has one consistent owner across containers.
USER 10001:10001

ENTRYPOINT ["python3", "-m", "ast_analyzer.server"]
CMD ["--socket", "/run/asm/ast.sock"]
