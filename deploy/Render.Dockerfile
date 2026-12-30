FROM node:24-alpine AS build
WORKDIR /app
COPY frontend/package*.json ./
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt npm ci
COPY frontend/ .
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY backend/requirements.txt .
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt python -m pip install --no-cache-dir -r requirements.txt \
    && groupadd --system cybershield \
    && useradd --system --gid cybershield --home-dir /app --no-create-home cybershield
COPY backend/app ./app
COPY backend/alembic ./alembic
COPY backend/alembic.ini .
COPY backend/scripts ./scripts
RUN chmod -R a+rX app alembic scripts alembic.ini
USER cybershield
COPY --from=build /app/dist /app/dist
COPY --chmod=644 deploy/render_app.py /app/
COPY --chmod=644 deploy/privacy.html /app/
USER root
RUN chmod -R a+rX /app/dist
USER cybershield
EXPOSE 10000
CMD ["python","render_app.py"]
