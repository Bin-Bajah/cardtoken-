FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    git cmake ninja-build gcc g++ libssl-dev ca-certificates

# liboqs 0.16.0 (record this version in the configuration record)
RUN git clone --depth 1 -b 0.16.0 https://github.com/open-quantum-safe/liboqs /tmp/liboqs \
 && cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON \
    -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX=/opt/oqs \
 && cmake --build /tmp/liboqs/build \
 && cmake --install /tmp/liboqs/build \
 && rm -rf /tmp/liboqs

ENV OQS_INSTALL_PATH=/opt/oqs
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
CMD ["pytest", "-v"]
