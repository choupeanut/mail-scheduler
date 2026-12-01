FROM python:3.12-slim
RUN useradd --system --uid 1000 mailer && mkdir /data && chown mailer /data
WORKDIR /app
COPY app.py index.html ./
USER mailer
# 排程用本地時間，TZ 要設成你所在的時區
ENV HOST=0.0.0.0 PORT=8025 DB_PATH=/data/mailer.db TZ=Asia/Taipei PYTHONUNBUFFERED=1
EXPOSE 8025
VOLUME /data
CMD ["python3", "app.py"]
