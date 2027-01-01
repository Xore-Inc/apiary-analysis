FROM ghcr.io/xore-inc/base-alpine:3.25@sha256:1516bc1944a50c0ab95539e1dfdaef48174a90f905c3e0064b51f64d19787d78
# The fonts stand in for the ones a document does not carry itself.
RUN apk add --no-cache python3 poppler-utils font-liberation font-noto
WORKDIR /app
COPY pages.py /app/pages.py
ENTRYPOINT ["python3", "/app/pages.py"]
