FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py auto_worker.py proxy_miner.py janitor.py chatgateway.py openai_auth.py ./

EXPOSE 8901

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8901"]
