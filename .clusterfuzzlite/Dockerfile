# ClusterFuzzLite builds the fuzz targets in fuzz/ in this image.
FROM gcr.io/oss-fuzz-base/base-builder-rust:v1@sha256:d00c92d66544aff1f020219c68ea9c5fabfd1dce786b4a7fefe1a3672d14ebff
# The image's nightly is older than the server's minimum Rust version.
ENV RUSTUP_TOOLCHAIN=nightly-2026-09-23
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
COPY . $SRC/mcp
WORKDIR $SRC/mcp
COPY .clusterfuzzlite/build.sh $SRC/
