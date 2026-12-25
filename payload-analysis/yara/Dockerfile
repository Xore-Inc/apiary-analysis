FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:1516bc1944a50c0ab95539e1dfdaef48174a90f905c3e0064b51f64d19787d78
RUN apk add --no-cache python3 yara
WORKDIR /app
COPY scanner.py /app/scanner.py
COPY rules /rules
RUN mkdir -p /results
ENTRYPOINT ["python3", "/app/scanner.py"]
