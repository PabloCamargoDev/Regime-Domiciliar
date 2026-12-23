# Regime domiciliar

## Rodar
    pip install -r requirements.txt
    flask --app app criar-admin
    python app.py

Abra a porta 5000. Sem DATABASE_URL, usa SQLite.

## Publicar
- Comando: gunicorn app:app
- Variáveis: DATABASE_URL (PostgreSQL), SECRET_KEY, HTTPS=1, UPLOAD_DIR (disco permanente)
