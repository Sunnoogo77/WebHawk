FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY webhawk ./webhawk
RUN pip install --no-cache-dir ".[pdf]" \
    && useradd --create-home --uid 1000 webhawk

# Le fichier de périmètre et les rapports vivent dans /work, monté depuis votre machine.
USER webhawk
WORKDIR /work
ENTRYPOINT ["webhawk"]
CMD ["--help"]
