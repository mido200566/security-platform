FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 API_HOST=0.0.0.0

COPY requirements.txt requirements-paid.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY api ./api
COPY core ./core
COPY modules ./modules
COPY dashboard ./dashboard
COPY data ./data

RUN useradd --create-home app && chown -R app /app/data
USER app
EXPOSE 8765
# API_TOKEN must be set at run time, otherwise the server refuses to start.
CMD ["python", "-m", "api.main"]
