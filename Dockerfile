FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./app/
# Files arrive from the deploy tarball with restrictive modes
# (0600 in the build workspace); the runtime user is appuser,
# so make the code readable before dropping privileges.
RUN chmod -R a+rX /app
RUN useradd -m -u 1000 appuser && mkdir -p /data && chown appuser:appuser /data
USER appuser
ENV DATA_DIR=/data
EXPOSE 8443
CMD ["python", "-m", "app.main"]
