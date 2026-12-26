# Intentional Dockerfile misconfigurations for SecForge IaC verification
FROM ubuntu:latest

ENV DB_SECRET_KEY="hardcoded_docker_secret_99"
ADD https://example.com/app.tar.gz /app/
RUN curl -sSL https://example.com/install.sh | bash

USER root
CMD ["/app/start.sh"]
