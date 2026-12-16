FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends     bash curl git ca-certificates dnsutils     && rm -rf /var/lib/apt/lists/*

COPY requirements.txt constraints.txt /app/
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

COPY . /app

RUN useradd -m scanner &&     mkdir -p /app/reports /app/database &&     chown -R scanner:scanner /app

USER scanner

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
