FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY simulate_alerts.py .
RUN useradd -m -u 1000 soar && chown -R soar:soar /app

USER soar
ENTRYPOINT ["python", "simulate_alerts.py"]
