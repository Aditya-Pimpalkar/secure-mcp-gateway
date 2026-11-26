FROM python:3.12-slim
RUN useradd --system --uid 10001 mcp
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY demo_servers.py .
COPY fixtures ./fixtures
USER 10001
ENTRYPOINT ["python", "demo_servers.py"]
