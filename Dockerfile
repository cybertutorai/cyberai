FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cyai.py jod-ai-mark.svg ./

ENV JOD_CYBER_HOST=0.0.0.0
ENV JOD_CYBER_PORT=8081
ENV JOD_CYBER_DATA_DIR=/data

EXPOSE 8081

CMD ["python", "cyai.py"]
