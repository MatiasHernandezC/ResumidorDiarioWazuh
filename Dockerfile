FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client \
    libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p logs database exports

RUN chmod +x monitor.py

ENV PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "monitor.py"]
CMD ["--config", "config.yml"]
