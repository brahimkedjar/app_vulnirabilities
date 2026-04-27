FROM kalilinux/kali-rolling

# Install Python + Kali recon tools (safe/passive subset only)
RUN apt-get update -q && apt-get install -y -q \
        python3 python3-pip \
        nmap \
        whatweb \
        gobuster \
        nuclei \
        amass \
        dnsrecon \
        sublist3r \
        httpx-toolkit \
        sslyze \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

# Optional: install requests for pentest_scanner.py / lab usage
RUN pip3 install --no-cache-dir requests --break-system-packages 2>/dev/null || true

# Reports volume
RUN mkdir -p /reports /var/log
VOLUME ["/reports"]

# Expose web UI
EXPOSE 8765

ENV REPORTS_DIR=/reports \
    LOG_FILE=/var/log/defensive_scanner.log \
    WEB_HOST=0.0.0.0 \
    WEB_PORT=8765

CMD ["python3", "vulnscan_web.py", "--host", "0.0.0.0", "--port", "8765", "--no-browser"]
