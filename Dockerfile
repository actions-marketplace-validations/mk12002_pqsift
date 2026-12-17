# docker build -t lattice .
# docker run --rm -v "$PWD:/src:ro" -v "$PWD/lattice-report:/out" lattice scan /src --out /out
FROM python:3.12-slim AS build
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-deps --wheel-dir /wheels .

FROM python:3.12-slim
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index /wheels/*.whl && rm -r /wheels \
    && useradd --create-home --uid 10001 lattice
USER lattice
WORKDIR /src
ENTRYPOINT ["lattice"]
CMD ["--help"]
