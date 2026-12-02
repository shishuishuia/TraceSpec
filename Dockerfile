ARG PYTHON_BASE=python:3.12-slim-bookworm@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b
FROM ${PYTHON_BASE}
LABEL org.opencontainers.image.title="TraceSpec DataCon agent"
LABEL contest.contract.version="2"
LABEL contest.runner.module="tracespec.contest"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONHASHSEED=0 PYTHONPATH=/opt/contest
WORKDIR /workspace
COPY tracespec /opt/contest/tracespec
COPY ["material/参赛者初始Docker/submission_agent", "/opt/contest/submission_agent"]
USER root
ENTRYPOINT ["python", "-m", "tracespec.contest"]
