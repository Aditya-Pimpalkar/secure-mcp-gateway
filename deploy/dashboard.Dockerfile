# Cloud image of the dashboard, with the published evaluation reports baked in (the Results page reads them).
# Build from the repository root:  docker build -f deploy/dashboard.Dockerfile -t mcpgw-dashboard .
FROM python:3.12-slim
RUN useradd --system --uid 10001 dash
WORKDIR /app
COPY dashboard/server.py dashboard/demo.py ./
COPY dashboard/static ./static
COPY eval/results/*.json /results/
ENV EVAL_RESULTS_DIR=/results
USER 10001
EXPOSE 8090
ENTRYPOINT ["python", "server.py", "--host", "0.0.0.0", "--port", "8090"]
