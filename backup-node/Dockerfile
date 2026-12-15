# rds-backup-node: забирает зашифрованные копии базы RDS с панели (исходящие запросы, портов не открывает)
FROM python:3.12-alpine
COPY node.py /app/node.py
ENV PYTHONUNBUFFERED=1 NODE_DATA=/data
VOLUME /data
CMD ["python", "/app/node.py"]
