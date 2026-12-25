# docker build -t pqsift .
# docker run --rm -v "$PWD:/src:ro" -v "$PWD/pqsift-report:/out" pqsift scan /src --out /out
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip wheel --no-deps --wheel-dir /wheels .

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
LABEL org.opencontainers.image.title="pqsift" \
      org.opencontainers.image.authors="Mohit Kumar" \
      org.opencontainers.image.source="https://github.com/mk12002/pqsift" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index /wheels/*.whl && rm -r /wheels \
    && useradd --create-home --uid 10001 pqsift
USER pqsift
WORKDIR /src
ENTRYPOINT ["pqsift"]
CMD ["--help"]
