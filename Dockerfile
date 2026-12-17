# docker build -t pqsift .
# docker run --rm -v "$PWD:/src:ro" -v "$PWD/pqsift-report:/out" pqsift scan /src --out /out
FROM python:3.12-slim AS build
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip wheel --no-deps --wheel-dir /wheels .

FROM python:3.12-slim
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
