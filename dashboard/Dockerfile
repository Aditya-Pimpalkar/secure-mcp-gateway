FROM python:3.12-slim
RUN useradd --system --uid 10001 dash
WORKDIR /app
COPY server.py demo.py ./
COPY static ./static
USER 10001
EXPOSE 8090
ENTRYPOINT ["python", "server.py", "--host", "0.0.0.0", "--port", "8090"]
