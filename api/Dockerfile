FROM python:3.15-slim
COPY . /app
WORKDIR /app
RUN mkdir -p /app/firmwares
RUN pip install -r requirements.txt
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "80"]
