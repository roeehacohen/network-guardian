FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 libgl1 libegl1 libxkbcommon0 libdbus-1-3 \
    chromium chromium-driver \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

RUN useradd --create-home guardian && chown -R guardian:guardian /app
USER guardian
ENV NETWORK_GUARDIAN_WEB_HOST=0.0.0.0
EXPOSE 8080
CMD ["waitress-serve", "--host=0.0.0.0", "--port=8080", "--call", "gui.web:create_app"]
