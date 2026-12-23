import os, secrets, uuid
from datetime import datetime, date, timedelta
from functools import wraps
import click
from flask import Flask, request, session, redirect, url_for, flash, abort, g, render_template_string, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
def secret_key():
    if os.getenv("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(BASE, ".secret")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read()

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secret_key(),
    SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///regime.db").replace("postgres://", "postgresql://", 1),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
)
UPLOADS = os.getenv("UPLOAD_DIR", os.path.join(BASE, "uploads"))
os.makedirs(UPLOADS, exist_ok=True)
db = SQLAlchemy(app)
ROLES = ["estudante", "professor", "coordenacao", "secretaria", "administrador"]
STAFF = ("secretaria", "coordenacao", "administrador")

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160), unique=True, nullable=False)
    password = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False)

class Req(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.ForeignKey("user.id"), nullable=False)
    student = db.relationship(User)
    reason = db.Column(db.Text, nullable=False)
    start = db.Column(db.Date, nullable=False)
    end = db.Column(db.Date, nullable=False)
    file = db.Column(db.String(80), nullable=False)
    status = db.Column(db.String(20), default="em análise", nullable=False)
    events = db.relationship("Event", order_by="Event.id")
    posts = db.relationship("Post", order_by="Post.id")

class Event(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    req_id = db.Column(db.ForeignKey("req.id"), nullable=False)
    author = db.Column(db.String(120))
    text = db.Column(db.Text)
    at = db.Column(db.DateTime, default=datetime.utcnow)

class Post(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    req_id = db.Column(db.ForeignKey("req.id"), nullable=False)
    author = db.Column(db.String(120))
    kind = db.Column(db.String(20))
    title = db.Column(db.String(160))
    body = db.Column(db.Text)
    due = db.Column(db.Date)

LAYOUT = """<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Regime domiciliar</title><style>
:root{color-scheme:light dark;--a:#1f5c4a;--l:#8884}
body{font:16px/1.6 system-ui,sans-serif;max-width:46rem;margin:auto;padding:1rem}
header{display:flex;gap:1rem;flex-wrap:wrap;border-bottom:4px solid var(--a);padding-bottom:.5rem}header b{margin-right:auto}
input,select,textarea{display:block;width:100%;box-sizing:border-box;font:inherit;padding:.5rem;margin:.2rem 0 1rem}
button{background:var(--a);color:#fff;border:0;border-radius:4px;padding:.6rem 1rem;font:inherit;cursor:pointer}
a{color:inherit}li{border-bottom:1px solid var(--l);padding:.5rem 0}.msg{border-left:4px solid var(--a);padding-left:.7rem}
</style><header><b>Regime domiciliar</b>{% if g.user %}<a href="/">Início</a>{% if g.user.role=='administrador' %}<a href="/usuarios">Usuários</a>{% endif %}
<span>{{g.user.name}} ({{g.user.role}})</span><a href="/sair">Sair</a>{% endif %}</header>
{% for m in get_flashed_messages() %}<p class="msg">{{m}}</p>{% endfor %}"""

def page(body, **kw):
    return render_template_string(LAYOUT + body, **kw)

CSRF = '<input type="hidden" name="csrf" value="{{session.csrf}}">'

@app.before_request
def guard():
    g.user = db.session.get(User, session["uid"]) if "uid" in session else None
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

def need(*roles):
    def deco(f):
        @wraps(f)
        def inner(*a, **k):
            if not g.user:
                return redirect(url_for("login"))
            if roles and g.user.role not in roles:
                abort(403)
            return f(*a, **k)
        return inner
    return deco

def field(name, limit=2000):
    value = request.form.get(name, "").strip()
    if not value or len(value) > limit:
        abort(400)
    return value

def make_user(name, email, password, role):
    email = email.lower()
    if role not in ROLES or len(password) < 8 or User.query.filter_by(email=email).first():
        return False
    db.session.add(User(name=name, email=email, password=generate_password_hash(password), role=role))
    db.session.commit()
    return True

FORM_LOGIN = """<h1>{{title}}</h1><form method="post">""" + CSRF + """
{% if signup %}<label>Nome<input name="name" required maxlength="120"></label>{% endif %}
<label>E-mail<input type="email" name="email" required></label><label>Senha<input type="password" name="password" required minlength="8"></label>
<button>{{title}}</button></form><p>{% if signup %}<a href="/entrar">Já tenho conta</a>{% else %}<a href="/cadastro">Criar conta de estudante</a>{% endif %}</p>"""

@app.route("/entrar", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = User.query.filter_by(email=field("email", 160).lower()).first()
        if u and check_password_hash(u.password, request.form.get("password", "")):
            session.clear()
            session["uid"] = u.id
            session.permanent = True
            return redirect("/")
        flash("E-mail ou senha incorretos.")
    return page(FORM_LOGIN, title="Entrar", signup=False)

@app.route("/cadastro", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        if make_user(field("name", 120), field("email", 160), field("password", 128), "estudante"):
            flash("Conta criada. Agora entre.")
            return redirect("/entrar")
        flash("Use um e-mail ainda não cadastrado e uma senha com 8 caracteres ou mais.")
    return page(FORM_LOGIN, title="Criar conta", signup=True)

@app.route("/sair")
def logout():
    session.clear()
    return redirect("/entrar")

@app.route("/", methods=["GET", "POST"])
@need()
def home():
    if request.method == "POST":
        if g.user.role != "estudante":
            abort(403)
        up = request.files.get("file")
        ext = os.path.splitext(up.filename)[1].lower() if up else ""
        try:
            start, end = date.fromisoformat(field("start")), date.fromisoformat(field("end"))
        except ValueError:
            abort(400)
        if ext not in (".pdf", ".jpg", ".jpeg", ".png") or end < start:
            flash("Envie um PDF, JPG ou PNG e confira as datas.")
            return redirect("/")
        name = uuid.uuid4().hex + ext
        up.save(os.path.join(UPLOADS, name))
        r = Req(student_id=g.user.id, reason=field("reason"), start=start, end=end, file=name)
        r.events.append(Event(author=g.user.name, text="Solicitação enviada"))
        db.session.add(r)
        db.session.commit()
        flash("Solicitação enviada.")
        return redirect("/")
    q = Req.query
    if g.user.role == "estudante":
        q = q.filter_by(student_id=g.user.id)
    elif g.user.role == "professor":
        q = q.filter_by(status="aprovado")
    return page("""{% if g.user.role=='estudante' %}<h2>Nova solicitação</h2><form method="post" enctype="multipart/form-data">""" + CSRF + """
<label>Motivo<textarea name="reason" required maxlength="2000"></textarea></label><label>Início<input type="date" name="start" required></label>
<label>Fim<input type="date" name="end" required></label><label>Atestado (PDF ou imagem, até 5 MB)<input type="file" name="file" required></label><button>Enviar solicitação</button></form>{% endif %}
<h2>Solicitações</h2><ul>{% for r in items %}<li><a href="/solicitacao/{{r.id}}">#{{r.id}} {{r.student.name}}</a>: {{r.status}}, de {{r.start.strftime('%d/%m/%Y')}} a {{r.end.strftime('%d/%m/%Y')}}</li>
{% else %}<li>Nenhuma solicitação por aqui.</li>{% endfor %}</ul>""", items=q.order_by(Req.id.desc()).all())

def get_req(rid):
    r = db.get_or_404(Req, rid)
    role = g.user.role
    if not (role in STAFF or (role == "estudante" and r.student_id == g.user.id) or (role == "professor" and r.status == "aprovado")):
        abort(403)
    return r

def next_status():
    return {"secretaria": {"em análise": ["pendente", "conferido"], "pendente": ["conferido"]},
            "coordenacao": {"conferido": ["aprovado", "recusado", "pendente"]}}.get(g.user.role, {})

@app.route("/solicitacao/<int:rid>", methods=["GET", "POST"])
@need()
def detail(rid):
    r = get_req(rid)
    options = next_status().get(r.status, [])
    if request.method == "POST":
        if request.form.get("status"):
            new = field("status")
            if new not in options:
                abort(403)
            r.status = new
            r.events.append(Event(author=g.user.name, text=f"{new}: {field('note')}"))
        elif g.user.role == "professor":
            kind, due = field("kind"), request.form.get("due")
            if kind not in ("material", "avaliação"):
                abort(400)
            try:
                due = date.fromisoformat(due) if due else None
            except ValueError:
                abort(400)
            r.posts.append(Post(author=g.user.name, kind=kind, title=field("title", 160), body=field("body"), due=due))
        else:
            abort(403)
        db.session.commit()
        return redirect(request.path)
    return page("""<h1>Solicitação #{{r.id}}</h1><p>{{r.student.name}}: <b>{{r.status}}</b></p>
{% if g.user.role!='professor' %}<p>{{r.reason}}</p><p><a href="/solicitacao/{{r.id}}/atestado">Baixar atestado</a></p>
<h2>Histórico</h2><ul>{% for e in r.events %}<li>{{e.at.strftime('%d/%m/%Y %H:%M')}} UTC, {{e.author}}: {{e.text}}</li>{% endfor %}</ul>{% endif %}
{% if options %}<form method="post">""" + CSRF + """<label>Novo status<select name="status">{% for o in options %}<option>{{o}}</option>{% endfor %}</select></label>
<label>Observação<textarea name="note" required></textarea></label><button>Salvar status</button></form>{% endif %}
<h2>Materiais e avaliações</h2><ul>{% for p in r.posts %}<li><b>{{p.title}}</b> ({{p.kind}}, {{p.author}}){% if p.due %}, prazo {{p.due.strftime('%d/%m/%Y')}}{% endif %}<br>{{p.body}}</li>{% else %}<li>Nada publicado ainda.</li>{% endfor %}</ul>
{% if g.user.role=='professor' %}<form method="post">""" + CSRF + """<label>Tipo<select name="kind"><option>material</option><option>avaliação</option></select></label>
<label>Título<input name="title" required maxlength="160"></label><label>Conteúdo ou link<textarea name="body" required></textarea></label><label>Prazo<input type="date" name="due"></label><button>Publicar</button></form>{% endif %}""", r=r, options=options)

@app.route("/solicitacao/<int:rid>/atestado")
@need("estudante", *STAFF)
def document(rid):
    return send_from_directory(UPLOADS, get_req(rid).file, as_attachment=True)

@app.route("/usuarios", methods=["GET", "POST"])
@need("administrador")
def users():
    if request.method == "POST":
        ok = make_user(field("name", 120), field("email", 160), field("password", 128), field("role"))
        flash("Usuário criado." if ok else "Confira o e-mail (sem repetir) e a senha (8 ou mais).")
        return redirect("/usuarios")
    return page("""<h1>Usuários</h1><form method="post">""" + CSRF + """<label>Nome<input name="name" required></label><label>E-mail<input type="email" name="email" required></label>
<label>Senha inicial<input type="password" name="password" required minlength="8"></label><label>Perfil<select name="role">{% for x in roles %}<option>{{x}}</option>{% endfor %}</select></label><button>Criar usuário</button></form>
<ul>{% for u in users %}<li>{{u.name}}, {{u.email}}, {{u.role}}</li>{% endfor %}</ul>""", roles=ROLES, users=User.query.order_by(User.name).all())

@app.cli.command("criar-admin")
@click.option("--name", prompt="Nome")
@click.option("--email", prompt="E-mail")
@click.option("--password", prompt="Senha", hide_input=True)
def create_admin(name, email, password):
    ok = make_user(name, email, password, "administrador")
    click.echo("Administrador criado." if ok else "Não foi possível: e-mail repetido ou senha curta.")

with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
