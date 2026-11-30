FROM python:3.12-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY app.py admin.html ./
RUN addgroup -S app && adduser -S -G app app && mkdir /data && chown app:app /data
USER app
EXPOSE 3000
CMD ["python", "app.py"]
