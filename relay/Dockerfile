FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY relay.py .

USER nobody
EXPOSE 9001
CMD ["python", "relay.py", "--host", "0.0.0.0", "--port", "9001"]
