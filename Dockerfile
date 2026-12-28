FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PORT=5001
EXPOSE 5001
CMD ["python3", "-m", "gunicorn", "-c", "gunicorn.conf.py", "chyweb_site:app"]
