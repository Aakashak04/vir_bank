FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY app /app/app
COPY waf_rules.yaml /app/data/waf_rules.yaml
COPY ratelimit_rules.yaml /app/data/ratelimit_rules.yaml
COPY load_test_ratelimit.py /app/load_test_ratelimit.py

EXPOSE 9000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "9000"]


