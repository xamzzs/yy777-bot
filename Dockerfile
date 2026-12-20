FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY db.py claim_bot.py tg_claim_bot.py captcha_solver.py ./
COPY captcha_glyphs ./captcha_glyphs
COPY yy777.db claim_bot_state.json generated_accounts.json bot_config.json ./
ENV YY777_DB_PATH=/data/yy777.db
CMD ["sh", "-c", "mkdir -p /data && if [ ! -f /data/yy777.db ] && [ -f /app/yy777.db ]; then cp /app/yy777.db /data/yy777.db; fi; python3 tg_claim_bot.py"]
