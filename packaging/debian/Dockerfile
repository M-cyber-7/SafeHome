FROM node:24-bookworm

ARG BUILDER_UID=1000
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl dpkg-dev pkg-config python3-venv \
    libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev libssl-dev \
    librsvg2-dev libdbus-1-dev \
    && rm -rf /var/lib/apt/lists/* \
    && if [ "$BUILDER_UID" != "$(id -u node)" ]; then usermod -u "$BUILDER_UID" node; fi

USER node
ENV PATH="/home/node/.cargo/bin:/home/node/python-build/bin:${PATH}"
RUN curl -fsSLo /tmp/safehome-rustup.sh https://sh.rustup.rs \
    && sh /tmp/safehome-rustup.sh -y --profile minimal --no-modify-path \
    && rm /tmp/safehome-rustup.sh \
    && python3 -m venv /home/node/python-build \
    && python -m pip install --no-cache-dir setuptools==84.2.1 wheel==0.48.0

WORKDIR /work
CMD ["python", "packaging/debian/build.py", "release/debian"]
