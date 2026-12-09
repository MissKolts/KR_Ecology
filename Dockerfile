FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ecology ecology
COPY run.py .
EXPOSE 8000
CMD ["python", "run.py", "serve", "--host", "0.0.0.0"]
