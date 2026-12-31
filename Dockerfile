FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY engine engine
COPY api api
COPY mappings mappings
COPY rules rules
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
