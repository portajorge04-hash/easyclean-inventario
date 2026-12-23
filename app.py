from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from database import get_db, init_db, USE_PG
from datetime import datetime, date, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import json
import os
import traceback
import random
import smtplib
from email.mime.text import MIMEText

app = Flask(__name__)
app.secret_key = 'easyclean_pro_2025_seguro'

@app.errorhandler(500)
def error_500(e):
    tb = traceback.format_exc()
    print(f"[ERROR 500] {request.url}\n{tb}")
    return render_template('error_500.html', error=str(e), tb=tb), 500

# ─── Autenticación ────────────────────────────────────────────────────────────

@app.before_request
def verificar_sesion():
    rutas_publicas = {
        'login', 'static',
        'solicitar_reset_password', 'verificar_codigo_reset', 'nueva_password_reset',
    }
    if request.endpoint and request.endpoint not in rutas_publicas:
        if 'user_id' not in session:
            return redirect(url_for('login'))

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('rol') != 'admin':
            flash('No tienes permisos para realizar esta acción.', 'danger')
            return redirect(request.referrer or url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated

def operario_o_admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('rol') not in ('admin', 'operario'):
            flash('No tienes permisos para realizar esta acción.', 'danger')
            return redirect(request.referrer or url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated

def es_admin():
    return session.get('rol') == 'admin'

def es_operario_o_admin():
    return session.get('rol') in ('admin', 'operario')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        username = request.form['username'].strip().lower()
        password = request.form['password']
        db = get_db()
        user = db.execute(
            "SELECT * FROM usuarios WHERE username=? AND activo=1", (username,)
        ).fetchone()
        db.close()
        if user and check_password_hash(user['password_hash'], password):
            session.permanent = True
            session['user_id']  = user['id']
            session['username'] = user['username']
            session['nombre']   = user['nombre']
            session['rol']      = user['rol']
            return redirect(url_for('dashboard'))
        flash('Usuario o contraseña incorrectos.', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

def enviar_correo(destinatario, asunto, cuerpo):
    """Envía un correo por SMTP. Requiere SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASS
    configurados como variables de entorno. No lanza excepción hacia afuera:
    devuelve True/False para que la ruta que llama decida qué mostrar al usuario."""
    host = os.environ.get('SMTP_HOST', '')
    port = int(os.environ.get('SMTP_PORT', '587') or 587)
    user = os.environ.get('SMTP_USER', '')
    pw   = os.environ.get('SMTP_PASS', '')
    remitente = os.environ.get('SMTP_FROM', user)
    if not (host and user and pw):
        print('[EMAIL] SMTP no configurado (faltan variables de entorno) — no se envió el correo.')
        return False
    try:
        msg = MIMEText(cuerpo)
        msg['Subject'] = asunto
        msg['From'] = remitente
        msg['To'] = destinatario
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.starttls()
            server.login(user, pw)
            server.sendmail(remitente, [destinatario], msg.as_string())
        return True
    except Exception as e:
        print(f'[EMAIL] Error enviando correo: {e}')
        return False

@app.route('/login/olvide-password', methods=['GET', 'POST'])
def solicitar_reset_password():
    if request.method == 'POST':
        db = get_db()
        identificador = request.form.get('identificador', '').strip().lower()
        usuario = db.execute(
            "SELECT * FROM usuarios WHERE (username=? OR email=?) AND activo=1",
            (identificador, identificador)
        ).fetchone()
        # Siempre mostramos el mismo mensaje exista o no el usuario, para no revelar qué cuentas existen
        if usuario and usuario['email']:
            codigo = f"{random.randint(0, 999999):06d}"
            expira = (datetime.now() + timedelta(minutes=15)).strftime('%Y-%m-%d %H:%M:%S')
            db.execute(
                "INSERT INTO password_reset_tokens (usuario_id, codigo, expira_en) VALUES (?,?,?)",
                (usuario['id'], codigo, expira)
            )
            db.commit()
            enviado = enviar_correo(
                usuario['email'],
                'Código para restablecer tu contraseña — EasyClean Inventario',
                f'Hola {usuario["nombre"]},\n\nTu código para restablecer la contraseña es: {codigo}\n'
                f'Este código vence en 15 minutos.\n\nSi no lo solicitaste, ignora este correo.'
            )
            session['reset_usuario_id'] = usuario['id']
            if not enviado:
                flash('No se pudo enviar el correo (revisa la configuración SMTP del servidor). Contacta a un administrador.', 'danger')
                db.close()
                return redirect(url_for('solicitar_reset_password'))
        db.close()
        flash('Si el usuario existe y tiene correo registrado, se envió un código de verificación.', 'info')
        return redirect(url_for('verificar_codigo_reset'))
    return render_template('reset_solicitar.html')

@app.route('/login/verificar-codigo', methods=['GET', 'POST'])
def verificar_codigo_reset():
    if request.method == 'POST':
        usuario_id = session.get('reset_usuario_id')
        codigo = request.form.get('codigo', '').strip()
        if not usuario_id:
            flash('Vuelve a solicitar el código.', 'warning')
            return redirect(url_for('solicitar_reset_password'))
        db = get_db()
        token = db.execute("""
            SELECT * FROM password_reset_tokens
            WHERE usuario_id=? AND codigo=? AND usado=0
            ORDER BY id DESC LIMIT 1
        """, (usuario_id, codigo)).fetchone()
        if not token or token['expira_en'] < datetime.now().strftime('%Y-%m-%d %H:%M:%S'):
            flash('Código inválido o vencido.', 'danger')
            db.close()
            return redirect(url_for('verificar_codigo_reset'))
        db.execute("UPDATE password_reset_tokens SET usado=1 WHERE id=?", (token['id'],))
        db.commit()
        db.close()
        session['reset_verificado'] = True
        return redirect(url_for('nueva_password_reset'))
    return render_template('reset_verificar.html')

@app.route('/login/nueva-password', methods=['GET', 'POST'])
def nueva_password_reset():
    usuario_id = session.get('reset_usuario_id')
    if not usuario_id or not session.get('reset_verificado'):
        flash('Primero verifica tu código.', 'warning')
        return redirect(url_for('solicitar_reset_password'))
    if request.method == 'POST':
        nueva_pw = request.form.get('password', '')
        if len(nueva_pw) < 6:
            flash('La contraseña debe tener al menos 6 caracteres.', 'warning')
            return redirect(url_for('nueva_password_reset'))
        db = get_db()
        db.execute("UPDATE usuarios SET password_hash=? WHERE id=?",
                   (generate_password_hash(nueva_pw), usuario_id))
        u = db.execute("SELECT username FROM usuarios WHERE id=?", (usuario_id,)).fetchone()
        registrar_log(db, 'Reset contraseña', 'Usuarios', f'{u["username"]} restableció su contraseña por correo')
        db.commit()
        db.close()
        session.pop('reset_usuario_id', None)
        session.pop('reset_verificado', None)
        flash('Contraseña actualizada. Ya puedes iniciar sesión.', 'success')
        return redirect(url_for('login'))
    return render_template('reset_nueva_password.html')

# ─── Gestión de usuarios (solo admin) ─────────────────────────────────────────

@app.route('/admin/usuarios', methods=['GET', 'POST'])
@admin_required
def admin_usuarios():
    db = get_db()
    if request.method == 'POST':
        accion = request.form.get('accion')
        if accion == 'nuevo':
            username = request.form['username'].strip().lower()
            nombre   = request.form['nombre'].strip()
            password = request.form['password']
            email    = request.form.get('email', '').strip().lower() or None
            rol      = request.form.get('rol', 'viewer')
            existe = db.execute("SELECT id FROM usuarios WHERE username=?", (username,)).fetchone()
            if existe:
                flash(f'El usuario "{username}" ya existe.', 'warning')
            else:
                db.execute(
                    "INSERT INTO usuarios (username, password_hash, nombre, rol, email) VALUES (?,?,?,?,?)",
                    (username, generate_password_hash(password), nombre, rol, email)
                )
                registrar_log(db, 'Nuevo usuario', 'Usuarios', f'{username} ({rol})')
                db.commit()
                flash(f'Usuario "{username}" creado correctamente.', 'success')
        elif accion == 'editar_email':
            uid   = request.form['usuario_id']
            email = request.form.get('email', '').strip().lower() or None
            u = db.execute("SELECT username FROM usuarios WHERE id=?", (uid,)).fetchone()
            db.execute("UPDATE usuarios SET email=? WHERE id=?", (email, uid))
            registrar_log(db, 'Editar email', 'Usuarios', f'{u["username"]} → {email}')
            db.commit()
            flash('Correo actualizado.', 'success')
        elif accion == 'toggle':
            uid = request.form['usuario_id']
            if int(uid) == session['user_id']:
                flash('No puedes desactivar tu propia cuenta.', 'warning')
            else:
                u = db.execute("SELECT username, activo FROM usuarios WHERE id=?", (uid,)).fetchone()
                db.execute("UPDATE usuarios SET activo = 1 - activo WHERE id=?", (uid,))
                estado = 'desactivado' if u['activo'] else 'activado'
                registrar_log(db, f'Usuario {estado}', 'Usuarios', u['username'])
                db.commit()
                flash('Estado del usuario actualizado.', 'info')
        elif accion == 'cambiar_password':
            uid       = request.form['usuario_id']
            nueva_pw  = request.form['nueva_password']
            u = db.execute("SELECT username FROM usuarios WHERE id=?", (uid,)).fetchone()
            db.execute("UPDATE usuarios SET password_hash=? WHERE id=?",
                       (generate_password_hash(nueva_pw), uid))
            registrar_log(db, 'Cambio contraseña', 'Usuarios', u['username'])
            db.commit()
            flash('Contraseña actualizada.', 'success')
        db.close()
        return redirect(url_for('admin_usuarios'))

    usuarios = db.execute("SELECT * FROM usuarios ORDER BY rol DESC, nombre").fetchall()
    db.close()
    return render_template('admin_usuarios.html', usuarios=usuarios)

@app.context_processor
def inject_now():
    tanque_actual = None
    if 'user_id' in session:
        try:
            db = get_db()
            t = obtener_tanque(db)
            if t and t['litros_actuales'] and t['litros_actuales'] > 0:
                prod = db.execute("SELECT nombre FROM productos WHERE id=?", (t['producto_id'],)).fetchone()
                tanque_actual = {'litros': t['litros_actuales'], 'producto': prod['nombre'] if prod else '—'}
            db.close()
        except Exception:
            tanque_actual = None
    return {'now': datetime.now(), 'session': session, 'USE_PG': USE_PG, 'tanque_actual': tanque_actual}

# ─── Helpers ──────────────────────────────────────────────────────────────────

def registrar_log(db, accion, modulo, descripcion):
    try:
        db.execute(
            "INSERT INTO log_actividad (usuario, accion, modulo, descripcion) VALUES (?,?,?,?)",
            (session.get('nombre', 'sistema'), accion, modulo, descripcion)
        )
    except Exception:
        pass  # nunca interrumpir la operación principal por un fallo de log

MESES_CODIGO = ['ENE', 'FEB', 'MAR', 'ABR', 'MAY', 'JUN', 'JUL', 'AGO', 'SEP', 'OCT', 'NOV', 'DIC']

def generar_codigo_lote(producto_id, db, fecha_produccion=None):
    """Código legible con la fecha de PRODUCCIÓN (no la del registro): MT-22DIC2026-001.
    Los lotes antiguos conservan su código (MT-20261222-001)."""
    prod = db.execute("SELECT nombre, prefijo_lote FROM productos WHERE id=?", (producto_id,)).fetchone()
    # Usar prefijo personalizado si existe, si no tomar iniciales del nombre
    if prod['prefijo_lote']:
        prefijo = prod['prefijo_lote'].upper()
    else:
        palabras = prod['nombre'].split()
        prefijo = ''.join(p[0].upper() for p in palabras if p)[:3]
    try:
        fecha = datetime.strptime(fecha_produccion, '%Y-%m-%d')
    except (TypeError, ValueError):
        fecha = datetime.now()
    fecha_txt = f"{fecha.day:02d}{MESES_CODIGO[fecha.month - 1]}{fecha.year}"
    ultimo = db.execute(
        "SELECT codigo_lote FROM lotes_produccion WHERE codigo_lote LIKE ? ORDER BY id DESC LIMIT 1",
        (f'{prefijo}-{fecha_txt}-%',)
    ).fetchone()
    seq = int(ultimo['codigo_lote'].split('-')[-1]) + 1 if ultimo else 1
    return f"{prefijo}-{fecha_txt}-{seq:03d}"

# Factor a gramos. Los líquidos se toman con densidad 1 (1 ml ≈ 1 g), igual que la fórmula.
_FACTOR_UNIDAD = {'kg': 1000.0, 'g': 1.0, 'l': 1000.0, 'ml': 1.0}

def convertir_unidad(cantidad, de, a):
    """Convierte entre kg, g, L y ml. Devuelve None si no se puede (ej. 'und' -> 'kg')."""
    de, a = (de or '').strip().lower(), (a or '').strip().lower()
    if de == a:
        return cantidad
    if de in _FACTOR_UNIDAD and a in _FACTOR_UNIDAD:
        return cantidad * _FACTOR_UNIDAD[de] / _FACTOR_UNIDAD[a]
    return None

def litros_y_factor(prod, litros_raw, num_lotes_raw=None):
    """Litros a mezclar y factor sobre la fórmula (que está escrita para un lote de
    litros_por_lote). 2 L de un producto de 5 L/lote = factor 0,4 de cada insumo.
    Si no llegan litros, se usa el número de lotes (formularios antiguos)."""
    por_lote = float(prod['litros_por_lote'] or 0)
    try:
        litros = float(str(litros_raw).replace(',', '.')) if litros_raw not in (None, '') else None
    except ValueError:
        litros = None
    if litros is None:
        try:
            lotes = max(1, int(num_lotes_raw or 1))
        except (TypeError, ValueError):
            lotes = 1
        litros = por_lote * lotes
    if litros <= 0 or por_lote <= 0:
        return None, None
    return round(litros, 4), litros / por_lote

def litros_de_formula(producto_id, db):
    """Cuánto suma la fórmula en litros (g y ml con densidad 1). Los ingredientes en
    unidades que no son de peso ni volumen (ej. 'und') no cuentan."""
    total_ml = 0.0
    for ing in db.execute("SELECT cantidad, unidad FROM formula_ingredientes WHERE producto_id=?",
                          (producto_id,)).fetchall():
        ml = convertir_unidad(ing['cantidad'] or 0, ing['unidad'], 'ml')
        if ml is not None:
            total_ml += ml
    return round(total_ml / 1000, 3)

def formula_descuadrada(prod, litros_formula):
    """La fórmula pesa bastante más que los litros que dice rendir el lote (ej. fórmula de
    5 L con 'Litros por lote' = 1): al producir se descontaría de más. Una fórmula que
    suma menos sí puede ser normal (agua u otros insumos que no se llevan en stock)."""
    por_lote = float(prod['litros_por_lote'] or 0)
    return por_lote > 0 and litros_formula > por_lote * 1.3

def calcular_consumo(producto_id, num_lotes, db):
    """num_lotes es el factor sobre la fórmula: puede ser fraccionario (ej. 0,4 = 2 L de un lote de 5 L)."""
    ingredientes = db.execute("""
        SELECT mp.id, mp.nombre, mp.unidad as unidad_stock,
               fi.cantidad, fi.unidad
        FROM formula_ingredientes fi
        JOIN materias_primas mp ON mp.id = fi.materia_prima_id
        WHERE fi.producto_id = ?
    """, (producto_id,)).fetchall()

    consumo = []
    for ing in ingredientes:
        cant_total = ing['cantidad'] * num_lotes
        # Normalizar todo a la unidad del stock
        cant_stock = convertir_unidad(cant_total, ing['unidad'], ing['unidad_stock'])
        if cant_stock is None:
            cant_stock = cant_total
        consumo.append({
            'mp_id': ing['id'],
            'nombre': ing['nombre'],
            'cantidad': round(cant_stock, 4),
            'unidad': ing['unidad_stock'],
            'cantidad_formula': ing['cantidad'],
            'unidad_formula': ing['unidad'],
        })
    return consumo

# ─── Producción de dos fases: helpers de envasado/tanque ──────────────────────

CAPACIDAD_TANQUE_ENVASADO_L = 20

def grupo_compatible(producto_a, producto_b):
    """¿Puede envasarse producto_a con líquido mezclado originalmente como producto_b?"""
    if producto_a is None or producto_b is None:
        return False
    if producto_a['id'] == producto_b['id']:
        return True
    ga = producto_a['formula_grupo_id']
    gb = producto_b['formula_grupo_id']
    return ga is not None and ga == gb

def generar_codigo_sesion(lote, db):
    n = db.execute(
        "SELECT COUNT(*) as n FROM envasado_sesiones WHERE lote_id=?", (lote['id'],)
    ).fetchone()['n']
    return f"{lote['codigo_lote']}-E{n + 1:02d}"

def litros_disponibles_lote(lote_id, db):
    lote = db.execute("SELECT litros_producidos FROM lotes_produccion WHERE id=?", (lote_id,)).fetchone()
    if not lote or lote['litros_producidos'] is None:
        return 0
    usados = db.execute(
        "SELECT COALESCE(SUM(litros_agregados),0) as total FROM envasado_sesiones WHERE lote_id=?",
        (lote_id,)
    ).fetchone()['total']
    return round(lote['litros_producidos'] - usados, 4)

def recalcular_tanque(db):
    """Recalcula desde cero el estado del tanque de envasado (litros_actuales,
    lote_id y formula_grupo_id actuales), reproduciendo en orden cronológico
    todas las sesiones de envasado desde el último evento de vaciado. Se llama
    después de CUALQUIER creación/edición/eliminación de una envasado_sesion,
    así una edición a una sesión antigua se refleja en cascada automáticamente."""
    ultimo_vaciado = db.execute(
        "SELECT fecha_hora FROM envasado_tanque_eventos WHERE tipo='vaciado' ORDER BY fecha_hora DESC, id DESC LIMIT 1"
    ).fetchone()
    desde = ultimo_vaciado['fecha_hora'] if ultimo_vaciado else '0000-00-00 00:00:00'

    sesiones = db.execute("""
        SELECT es.*, p.tamano_envase_ml, p.formula_grupo_id as producto_grupo_id
        FROM envasado_sesiones es JOIN productos p ON p.id = es.producto_id
        WHERE (es.fecha || ' ' || COALESCE(es.hora_inicio, '00:00')) >= ?
        ORDER BY es.fecha ASC, COALESCE(es.hora_inicio, '00:00') ASC, es.id ASC
    """, (desde,)).fetchall()

    litros = 0.0
    lote_id = None
    producto_id = None
    grupo_id = None
    for s in sesiones:
        litros += s['litros_agregados'] or 0
        litros -= (s['unidades_envasadas'] or 0) * s['tamano_envase_ml'] / 1000
        litros = max(0.0, litros)
        lote_id = s['lote_id']
        producto_id = s['producto_id']
        grupo_id = s['producto_grupo_id']

    if litros <= 0:
        lote_id = None
        producto_id = None
        grupo_id = None

    db.execute("""
        UPDATE envasado_tanque
        SET lote_id=?, producto_id=?, formula_grupo_id=?, litros_actuales=?, actualizado_en=CURRENT_TIMESTAMP
        WHERE id=1
    """, (lote_id, producto_id, grupo_id, round(litros, 4)))

def obtener_tanque(db):
    t = db.execute("SELECT * FROM envasado_tanque WHERE id=1").fetchone()
    if not t:
        db.execute(
            "INSERT INTO envasado_tanque (id, lote_id, producto_id, formula_grupo_id, litros_actuales) "
            "VALUES (1, NULL, NULL, NULL, 0)")
        db.commit()
        t = db.execute("SELECT * FROM envasado_tanque WHERE id=1").fetchone()
    return t

def verificar_stock_suficiente(db, deltas):
    """deltas: lista de (tabla, columna_stock, id, cantidad_a_descontar, nombre_para_mensaje).
    Solo lee, no escribe. Devuelve lista de mensajes de faltantes (vacía si todo alcanza)."""
    faltantes = []
    for tabla, columna_stock, row_id, cantidad, nombre in deltas:
        row = db.execute(f"SELECT {columna_stock} as stock FROM {tabla} WHERE id=?", (row_id,)).fetchone()
        stock_actual = row['stock'] if row else 0
        if stock_actual - cantidad < 0:
            faltantes.append(f'{nombre}: disponible {stock_actual}, se necesitan {cantidad}')
    return faltantes

CATEGORIAS_EMPAQUE = {
    'Envase': 'Se descuenta al envasar (envase, tapa, subtapa…)',
    'Etiqueta': 'Se descuenta al etiquetar',
    'Otro': 'No se descuenta automáticamente',
}

MOTIVOS_CONTEO = ('Conteo físico', 'Conciliación')

def mover_mp(db, mp_id, cantidad, tipo, motivo, referencia='', observaciones='', fecha=None, siempre=False):
    """Kardex de materia prima: aplica el delta (en la unidad del stock) y lo deja
    registrado con el stock resultante. siempre=True registra aunque el delta sea 0
    (un conteo físico que cuadra también es un punto de partida de la conciliación)."""
    cantidad = round(float(cantidad), 4)
    if cantidad == 0 and not siempre:
        return
    db.execute("UPDATE materias_primas SET stock_actual = stock_actual + ? WHERE id=?", (cantidad, mp_id))
    row = db.execute("SELECT stock_actual FROM materias_primas WHERE id=?", (mp_id,)).fetchone()
    db.execute("""
        INSERT INTO movimientos_mp
        (materia_prima_id, tipo, cantidad, stock_resultante, fecha, motivo, referencia, responsable, observaciones)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (mp_id, tipo, cantidad, row['stock_actual'] if row else None,
          fecha or date.today().isoformat(), motivo, referencia,
          session.get('nombre', 'sistema'), observaciones))

def mover_empaque(db, emp_id, cantidad, tipo, motivo, referencia='', observaciones='', fecha=None, siempre=False):
    """Único punto que modifica tipos_empaque.stock_actual: aplica el delta
    (positivo suma, negativo resta) y deja el movimiento en el kardex
    movimientos_empaque con el stock resultante."""
    cantidad = int(cantidad)
    if cantidad == 0 and not siempre:
        return
    db.execute("UPDATE tipos_empaque SET stock_actual = stock_actual + ? WHERE id=?", (cantidad, emp_id))
    row = db.execute("SELECT stock_actual FROM tipos_empaque WHERE id=?", (emp_id,)).fetchone()
    db.execute("""
        INSERT INTO movimientos_empaque
        (tipo_empaque_id, tipo, cantidad, stock_resultante, fecha, motivo, referencia, responsable, observaciones)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (emp_id, tipo, cantidad, row['stock_actual'] if row else None,
          fecha or date.today().isoformat(), motivo, referencia,
          session.get('nombre', 'sistema'), observaciones))

# ─── Dashboard ────────────────────────────────────────────────────────────────

@app.route('/')
def dashboard():
    db = get_db()
    productos = db.execute("SELECT * FROM productos").fetchall()

    mes_actual = datetime.now().strftime('%Y-%m')
    stats = {}
    for p in productos:
        ultimo = db.execute(
            "SELECT fecha as fecha_produccion, unidades_envasadas as unidades_producidas "
            "FROM envasado_sesiones WHERE producto_id=? ORDER BY id DESC LIMIT 1",
            (p['id'],)
        ).fetchone()
        total_mes = db.execute(
            "SELECT COALESCE(SUM(unidades_envasadas),0) as total FROM envasado_sesiones "
            "WHERE producto_id=? AND substr(fecha, 1, 7)=?",
            (p['id'], mes_actual)
        ).fetchone()['total']
        stats[p['id']] = {'ultimo': ultimo, 'total_mes': total_mes}

    # Alertas de stock bajo
    alertas_mp = db.execute(
        "SELECT nombre, stock_actual, stock_minimo, unidad FROM materias_primas WHERE stock_actual <= stock_minimo AND activo=1"
    ).fetchall()
    alertas_emp = db.execute(
        "SELECT te.nombre, te.stock_actual, te.stock_minimo FROM tipos_empaque te WHERE stock_actual <= stock_minimo"
    ).fetchall()

    # Últimos 5 lotes
    ultimos_lotes = db.execute("""
        SELECT lp.*, p.nombre as producto_nombre
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        ORDER BY lp.id DESC LIMIT 5
    """).fetchall()

    # Envasado (unidades reales) últimos 7 días para gráfico
    hace_7 = (datetime.now() - timedelta(days=7)).strftime('%Y-%m-%d')
    datos_grafico = db.execute("""
        SELECT es.fecha as fecha_produccion, p.nombre as producto,
               SUM(es.unidades_envasadas) as total
        FROM envasado_sesiones es JOIN productos p ON p.id=es.producto_id
        WHERE es.fecha >= ?
        GROUP BY es.fecha, es.producto_id, p.nombre
        ORDER BY es.fecha
    """, (hace_7,)).fetchall()

    pend = calcular_pendientes(db)
    db.close()
    return render_template('dashboard.html',
        pend=pend,
        productos=productos, stats=stats,
        alertas_mp=alertas_mp, alertas_emp=alertas_emp,
        ultimos_lotes=ultimos_lotes,
        datos_grafico=json.dumps([{k: r[k] for k in r.keys()} for r in datos_grafico])
    )

# ─── Pendientes (flujo de producción paso a paso) ──────────────────────────────

def calcular_pendientes(db):
    """Todo lo que está a mitad de camino entre la mezcla y el producto terminado,
    agrupado por el siguiente paso que le toca."""
    lotes_abiertos = db.execute("""
        SELECT lp.*, p.nombre as producto_nombre
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE COALESCE(lp.cerrado, 0)=0
        ORDER BY lp.fecha_produccion, lp.id
    """).fetchall()
    qc, envasar = [], []
    for l in lotes_abiertos:
        fila = {k: l[k] for k in l.keys()}
        fase = l['fase_actual'] or 'Control Calidad'
        if fase == 'Control Calidad':
            qc.append(fila)
        elif fase == 'Aprobado':
            fila['litros_disponibles'] = litros_disponibles_lote(l['id'], db)
            fila['sesiones'] = db.execute(
                "SELECT COUNT(*) as n FROM envasado_sesiones WHERE lote_id=?", (l['id'],)).fetchone()['n']
            envasar.append(fila)

    sesiones = []
    for s in db.execute("""
        SELECT es.*, p.nombre as producto_nombre, lp.codigo_lote
        FROM envasado_sesiones es
        JOIN productos p ON p.id=es.producto_id
        JOIN lotes_produccion lp ON lp.id=es.lote_id
        ORDER BY es.fecha, es.id
    """).fetchall():
        est = estado_sesion(s)
        if est['terminada']:
            continue
        ultimo = db.execute(
            "SELECT fecha, usuario FROM envasado_avances WHERE envasado_id=? ORDER BY id DESC LIMIT 1", (s['id'],)
        ).fetchone()
        fila = {k: s[k] for k in s.keys()}
        fila['est'] = est
        fila['ultimo'] = f'{ultimo["fecha"]} por {ultimo["usuario"]}' if ultimo else f'Envasado el {s["fecha"]}'
        sesiones.append(fila)

    # Para el cierre en bloque: se sugiere cerrar todo menos el lote abierto más reciente de cada producto
    abiertos = qc + envasar
    mas_reciente = {}
    for l in abiertos:
        actual = mas_reciente.get(l['producto_id'])
        if actual is None or (l['fecha_produccion'], l['id']) > (actual['fecha_produccion'], actual['id']):
            mas_reciente[l['producto_id']] = l
    for l in abiertos:
        l['sugerir_cierre'] = mas_reciente[l['producto_id']]['id'] != l['id']
        if 'litros_disponibles' not in l:
            l['litros_disponibles'] = litros_disponibles_lote(l['id'], db)
    abiertos.sort(key=lambda l: (l['fecha_produccion'], l['id']))

    return {'qc': qc, 'envasar': envasar, 'sesiones': sesiones, 'abiertos': abiertos,
            'total': len(qc) + len(envasar) + len(sesiones)}

@app.route('/pendientes')
def pendientes():
    db = get_db()
    p = calcular_pendientes(db)
    tanque = obtener_tanque(db)
    tanque_producto = None
    if tanque['producto_id'] and tanque['litros_actuales']:
        tanque_producto = db.execute("SELECT nombre FROM productos WHERE id=?", (tanque['producto_id'],)).fetchone()
    stock_terminado = db.execute("SELECT nombre, stock_actual FROM productos ORDER BY nombre").fetchall()
    db.close()
    return render_template('pendientes.html', p=p, tanque=tanque, tanque_producto=tanque_producto,
                           stock_terminado=stock_terminado,
                           es_operario_o_admin=es_operario_o_admin(), es_admin=es_admin())

# ─── Producción ───────────────────────────────────────────────────────────────

@app.route('/produccion')
def produccion_lista():
    db = get_db()
    filtro_prod = request.args.get('producto', '')
    filtro_fecha = request.args.get('fecha', '')
    q = """
        SELECT lp.*, p.nombre as producto_nombre
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE 1=1
    """
    params = []
    if filtro_prod:
        q += " AND lp.producto_id=?"; params.append(filtro_prod)
    if filtro_fecha:
        q += " AND lp.fecha_produccion=?"; params.append(filtro_fecha)
    q += " ORDER BY lp.id DESC"
    lotes = db.execute(q, params).fetchall()

    # Obtener operarios por lote
    lote_ops = {}
    for lote in lotes:
        ops = db.execute("""
            SELECT o.nombre FROM lote_operarios lo
            JOIN operarios o ON o.id=lo.operario_id
            WHERE lo.lote_id=?
        """, (lote['id'],)).fetchall()
        lote_ops[lote['id']] = [o['nombre'] for o in ops]

    productos = db.execute("SELECT * FROM productos").fetchall()
    db.close()
    return render_template('produccion_lista.html', lotes=lotes, lote_ops=lote_ops, productos=productos,
                           filtro_prod=filtro_prod, filtro_fecha=filtro_fecha)

@app.route('/produccion/nueva', methods=['GET', 'POST'])
@operario_o_admin_required
def produccion_nueva():
    db = get_db()
    if request.method == 'POST':
        producto_id = int(request.form['producto_id'])
        fecha = request.form['fecha_produccion']
        hora_inicio = request.form.get('hora_inicio', '')
        hora_fin = request.form.get('hora_fin', '')
        observaciones = request.form.get('observaciones', '')
        operarios_ids = request.form.getlist('operarios')
        forzar_negativo = es_admin() and request.form.get('forzar_stock_negativo') == 'on'
        retroactivo = es_admin() and request.form.get('retroactivo') == 'on'

        prod = db.execute("SELECT * FROM productos WHERE id=?", (producto_id,)).fetchone()
        litros_producidos, factor = litros_y_factor(prod, request.form.get('litros'), request.form.get('num_lotes'))
        if not litros_producidos:
            flash('Escribe cuántos litros vas a mezclar (mayor que 0).', 'warning')
            db.close()
            return redirect(url_for('produccion_nueva'))
        # num_lotes queda como dato informativo (lotes completos equivalentes, mínimo 1)
        num_lotes = max(1, round(factor))

        consumo = calcular_consumo(producto_id, factor, db)

        if retroactivo:
            if not observaciones.strip():
                db.close()
                flash('Para un registro retroactivo debes explicar en Observaciones por qué se ajustó manualmente el consumo.', 'warning')
                return redirect(url_for('produccion_nueva'))
            # El admin edita manualmente cuánto descontar de cada insumo (mismo orden que se mostró en la tabla)
            cantidades_ajustadas = {}
            for mp_id_str, cant_str in zip(request.form.getlist('mp_ids'), request.form.getlist('mp_cantidades')):
                try:
                    cantidades_ajustadas[int(mp_id_str)] = max(0.0, float(cant_str))
                except (ValueError, TypeError):
                    cantidades_ajustadas[int(mp_id_str)] = 0.0
            consumo_ajustado = []
            for item in consumo:
                cantidad = round(cantidades_ajustadas.get(item['mp_id'], 0.0), 4)
                if cantidad > 0:
                    nuevo = dict(item)
                    nuevo['cantidad'] = cantidad
                    consumo_ajustado.append(nuevo)
            consumo = consumo_ajustado

        # Verificar stock suficiente de materia prima ANTES de escribir nada
        deltas = [('materias_primas', 'stock_actual', item['mp_id'], item['cantidad'], item['nombre'])
                  for item in consumo]
        faltantes = verificar_stock_suficiente(db, deltas)
        if faltantes and not forzar_negativo:
            db.close()
            flash('No hay materia prima suficiente para esta mezcla: ' + '; '.join(faltantes) +
                  '. Un administrador puede forzar la operación si el stock en el sistema está desactualizado.', 'danger')
            return redirect(url_for('produccion_nueva'))

        codigo = generar_codigo_lote(producto_id, db, fecha)

        db.execute("""
            INSERT INTO lotes_produccion
            (codigo_lote, producto_id, fecha_produccion, hora_inicio, hora_fin,
             num_lotes, observaciones, litros_producidos, formula_grupo_id, fase_actual, consumo_ajustado_manual)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (codigo, producto_id, fecha, hora_inicio, hora_fin,
              num_lotes, observaciones, litros_producidos, prod['formula_grupo_id'], 'Control Calidad',
              1 if retroactivo else 0))

        lote_id = db.last_id()

        for op_id in operarios_ids:
            db.execute("INSERT OR IGNORE INTO lote_operarios VALUES (?,?)", (lote_id, op_id))

        # Descontar materia prima (puede quedar negativa solo si un admin forzó la operación)
        for item in consumo:
            db.execute(
                "INSERT INTO lote_consumo_mp (lote_id, materia_prima_id, cantidad_usada, unidad) VALUES (?,?,?,?)",
                (lote_id, item['mp_id'], item['cantidad'], item['unidad'])
            )
            db.execute(
                "UPDATE materias_primas SET stock_actual = stock_actual - ? WHERE id=?",
                (item['cantidad'], item['mp_id'])
            )

        if faltantes:
            registrar_log(db, 'Stock forzado a negativo', 'Producción',
                          f'Lote {codigo} — {"; ".join(faltantes)} (forzado por {session.get("nombre","")})')

        if retroactivo:
            registrar_log(db, 'Nuevo lote (registro retroactivo, ajuste manual)', 'Producción',
                          f'Lote {codigo} — {prod["nombre"]} {litros_producidos} L — '
                          f'consumo ajustado a mano por {session.get("nombre","")}: {observaciones}')
        else:
            registrar_log(db, 'Nuevo lote (mezcla)', 'Producción',
                          f'Lote {codigo} — {prod["nombre"]} {litros_producidos} L')
        db.commit()
        flash(f'Lote {codigo} mezclado correctamente ({litros_producidos} L). '
              f'Pasa por Control de Calidad antes de poder envasarlo.', 'success')
        db.close()
        return redirect(url_for('produccion_detalle', lote_id=lote_id))

    productos = db.execute("SELECT * FROM productos").fetchall()
    operarios = db.execute("SELECT * FROM operarios WHERE activo=1 ORDER BY nombre").fetchall()
    hoy = date.today().isoformat()
    db.close()
    return render_template('produccion_nueva.html', productos=productos, operarios=operarios, hoy=hoy,
                           es_admin=es_admin())

@app.route('/produccion/formula/<int:producto_id>/<int:num_lotes>')
def formula_json(producto_id, num_lotes):
    db = get_db()
    consumo = calcular_consumo(producto_id, num_lotes, db)
    prod = db.execute("SELECT * FROM productos WHERE id=?", (producto_id,)).fetchone()
    for item in consumo:
        mp = db.execute("SELECT stock_actual FROM materias_primas WHERE id=?", (item['mp_id'],)).fetchone()
        item['stock_actual'] = mp['stock_actual'] if mp else 0
        item['disponible'] = round((mp['stock_actual'] if mp else 0) - item['cantidad'], 4)
    litros = round((prod['litros_por_lote'] or 0) * num_lotes, 4)
    db.close()
    return jsonify({
        'consumo': consumo,
        'litros_producidos': litros,
    })

@app.route('/produccion/formula-litros/<int:producto_id>')
def formula_litros_json(producto_id):
    """Consumo de materia prima para los litros pedidos (?litros=2.5), proporcional a la fórmula."""
    db = get_db()
    prod = db.execute("SELECT * FROM productos WHERE id=?", (producto_id,)).fetchone()
    if not prod:
        db.close()
        return jsonify({'error': 'Producto no encontrado'}), 404
    litros, factor = litros_y_factor(prod, request.args.get('litros'))
    if not litros:
        db.close()
        return jsonify({'consumo': [], 'litros_producidos': 0, 'litros_por_lote': prod['litros_por_lote'], 'factor': 0})
    consumo = calcular_consumo(producto_id, factor, db)
    for item in consumo:
        mp = db.execute("SELECT stock_actual FROM materias_primas WHERE id=?", (item['mp_id'],)).fetchone()
        item['stock_actual'] = mp['stock_actual'] if mp else 0
        item['disponible'] = round((mp['stock_actual'] if mp else 0) - item['cantidad'], 4)
    litros_formula = litros_de_formula(producto_id, db)
    db.close()
    return jsonify({'consumo': consumo, 'litros_producidos': litros,
                    'litros_por_lote': prod['litros_por_lote'], 'factor': round(factor, 4),
                    'litros_formula': litros_formula,
                    'formula_descuadrada': formula_descuadrada(prod, litros_formula)})

FASES_LOTE = ['Control Calidad', 'Aprobado']
FASES_ENVASADO = ['Envasado', 'Etiquetado', 'Almacenado']

@app.route('/produccion/<int:lote_id>')
def produccion_detalle(lote_id):
    db = get_db()
    lote = db.execute("""
        SELECT lp.*, p.nombre as producto_nombre, p.tamano_envase_ml
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE lp.id=?
    """, (lote_id,)).fetchone()
    if not lote:
        flash('Lote no encontrado.', 'danger')
        return redirect(url_for('produccion_lista'))

    operarios = db.execute("""
        SELECT o.nombre, o.cargo FROM lote_operarios lo
        JOIN operarios o ON o.id=lo.operario_id WHERE lo.lote_id=?
    """, (lote_id,)).fetchall()

    consumo_mp = db.execute("""
        SELECT mp.nombre, lc.cantidad_usada, lc.unidad
        FROM lote_consumo_mp lc JOIN materias_primas mp ON mp.id=lc.materia_prima_id
        WHERE lc.lote_id=?
    """, (lote_id,)).fetchall()

    consumo_emp = db.execute("""
        SELECT te.nombre, lc.cantidad_usada
        FROM lote_consumo_empaque lc JOIN tipos_empaque te ON te.id=lc.tipo_empaque_id
        WHERE lc.lote_id=?
    """, (lote_id,)).fetchall()

    fase_actual = lote['fase_actual'] if lote['fase_actual'] else 'Control Calidad'
    litros_disp = litros_disponibles_lote(lote_id, db) if lote['litros_producidos'] is not None else None

    sesiones = db.execute("""
        SELECT es.*, p.nombre as producto_nombre
        FROM envasado_sesiones es JOIN productos p ON p.id = es.producto_id
        WHERE es.lote_id=? ORDER BY es.fecha DESC, es.id DESC
    """, (lote_id,)).fetchall()

    db.close()
    return render_template('produccion_detalle.html',
        lote=lote, operarios=operarios,
        consumo_mp=consumo_mp, consumo_emp=consumo_emp,
        fase_actual=fase_actual, litros_disp=litros_disp, sesiones=sesiones,
        es_operario_o_admin=es_operario_o_admin(),
    )

@app.route('/produccion/<int:lote_id>/editar', methods=['GET', 'POST'])
@admin_required
def editar_lote(lote_id):
    db = get_db()
    lote = db.execute("""
        SELECT lp.*, p.nombre as producto_nombre, p.unidades_por_lote as uds_por_lote
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE lp.id=?
    """, (lote_id,)).fetchone()

    if not lote:
        flash('Lote no encontrado.', 'danger')
        db.close()
        return redirect(url_for('produccion_lista'))

    tiene_sesiones = db.execute(
        "SELECT COUNT(*) as n FROM envasado_sesiones WHERE lote_id=?", (lote_id,)
    ).fetchone()['n'] > 0

    if request.method == 'POST':
        nueva_fecha       = request.form['fecha_produccion']
        nueva_hora_inicio = request.form.get('hora_inicio', '')
        nueva_hora_fin    = request.form.get('hora_fin', '')
        nuevas_obs        = request.form.get('observaciones', '')
        nuevos_operarios  = request.form.getlist('operarios')
        prod = db.execute("SELECT * FROM productos WHERE id=?", (lote['producto_id'],)).fetchone()
        litros_actuales = lote['litros_producidos'] or round((prod['litros_por_lote'] or 0) * (lote['num_lotes'] or 1), 4)
        nuevos_litros, factor = litros_y_factor(prod, request.form.get('litros_producidos', litros_actuales))
        if not nuevos_litros:
            flash('Los litros mezclados deben ser mayores que 0.', 'warning')
            db.close()
            return redirect(url_for('editar_lote', lote_id=lote_id))
        cambio_litros = abs(nuevos_litros - litros_actuales) > 0.0001
        nuevo_num_lotes = max(1, round(factor)) if cambio_litros else lote['num_lotes']

        if tiene_sesiones and cambio_litros:
            flash('Ya se registraron sesiones de envasado desde este lote — no se pueden cambiar los litros '
                  'mezclados. Elimina esas sesiones primero si necesitas corregirlos.', 'danger')
            db.close()
            return redirect(url_for('editar_lote', lote_id=lote_id))

        # Ajuste de stock e inventario de litros solo si cambiaron los litros (y no hay envasados aún)
        if cambio_litros:
            # Revertir consumo de MP original
            for c in db.execute(
                "SELECT materia_prima_id, cantidad_usada FROM lote_consumo_mp WHERE lote_id=?",
                (lote_id,)
            ).fetchall():
                db.execute(
                    "UPDATE materias_primas SET stock_actual = stock_actual + ? WHERE id=?",
                    (c['cantidad_usada'], c['materia_prima_id'])
                )
            # Calcular y aplicar nuevo consumo de MP
            nuevo_consumo = calcular_consumo(lote['producto_id'], factor, db)
            db.execute("DELETE FROM lote_consumo_mp WHERE lote_id=?", (lote_id,))
            for item in nuevo_consumo:
                db.execute(
                    "INSERT INTO lote_consumo_mp (lote_id, materia_prima_id, cantidad_usada, unidad) VALUES (?,?,?,?)",
                    (lote_id, item['mp_id'], item['cantidad'], item['unidad'])
                )
                db.execute(
                    "UPDATE materias_primas SET stock_actual = stock_actual - ? WHERE id=?",
                    (item['cantidad'], item['mp_id'])
                )
        else:
            nuevos_litros = lote['litros_producidos']

        # Actualizar campos del lote
        db.execute("""
            UPDATE lotes_produccion SET
                fecha_produccion=?, hora_inicio=?, hora_fin=?,
                num_lotes=?, observaciones=?, litros_producidos=?
            WHERE id=?
        """, (
            nueva_fecha, nueva_hora_inicio, nueva_hora_fin,
            nuevo_num_lotes, nuevas_obs, nuevos_litros, lote_id
        ))

        # Actualizar operarios
        db.execute("DELETE FROM lote_operarios WHERE lote_id=?", (lote_id,))
        for op_id in nuevos_operarios:
            db.execute("INSERT OR IGNORE INTO lote_operarios VALUES (?,?)", (lote_id, op_id))

        registrar_log(db, 'Editar lote', 'Producción',
                      f'Lote {lote["codigo_lote"]} editado por {session.get("nombre","")}')
        db.commit()
        flash(f'Lote {lote["codigo_lote"]} actualizado correctamente.', 'success')
        db.close()
        return redirect(url_for('produccion_lista'))

    # GET — cargar datos actuales
    operarios_lote_ids = [
        o['operario_id'] for o in db.execute(
            "SELECT operario_id FROM lote_operarios WHERE lote_id=?", (lote_id,)
        ).fetchall()
    ]
    todos_operarios = db.execute(
        "SELECT * FROM operarios WHERE activo=1 ORDER BY nombre"
    ).fetchall()
    empaques_lote = db.execute("""
        SELECT lce.tipo_empaque_id, lce.cantidad_usada, te.nombre
        FROM lote_consumo_empaque lce
        JOIN tipos_empaque te ON te.id=lce.tipo_empaque_id
        WHERE lce.lote_id=?
    """, (lote_id,)).fetchall()
    consumo_mp = db.execute("""
        SELECT mp.nombre, lc.cantidad_usada, lc.unidad
        FROM lote_consumo_mp lc JOIN materias_primas mp ON mp.id=lc.materia_prima_id
        WHERE lc.lote_id=?
    """, (lote_id,)).fetchall()

    db.close()
    return render_template('produccion_editar.html',
        lote=lote,
        operarios_lote_ids=operarios_lote_ids,
        todos_operarios=todos_operarios,
        empaques_lote=empaques_lote,
        consumo_mp=consumo_mp,
        tiene_sesiones=tiene_sesiones,
    )

@app.route('/produccion/<int:lote_id>/eliminar', methods=['POST'])
@admin_required
def eliminar_lote(lote_id):
    db = get_db()
    lote = db.execute("""
        SELECT lp.*, p.nombre as producto_nombre
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE lp.id=?
    """, (lote_id,)).fetchone()
    if not lote:
        flash('Lote no encontrado.', 'danger')
        db.close()
        return redirect(url_for('produccion_lista'))

    tiene_sesiones = db.execute(
        "SELECT COUNT(*) as n FROM envasado_sesiones WHERE lote_id=?", (lote_id,)
    ).fetchone()['n'] > 0
    if tiene_sesiones:
        flash('Este lote ya tiene sesiones de envasado registradas. Elimina esas sesiones primero.', 'danger')
        db.close()
        return redirect(url_for('produccion_detalle', lote_id=lote_id))

    for c in db.execute(
        "SELECT materia_prima_id, cantidad_usada FROM lote_consumo_mp WHERE lote_id=?", (lote_id,)
    ).fetchall():
        db.execute("UPDATE materias_primas SET stock_actual = stock_actual + ? WHERE id=?",
                   (c['cantidad_usada'], c['materia_prima_id']))
    db.execute("DELETE FROM lote_consumo_mp WHERE lote_id=?", (lote_id,))

    for ce in db.execute(
        "SELECT tipo_empaque_id, cantidad_usada FROM lote_consumo_empaque WHERE lote_id=?", (lote_id,)
    ).fetchall():
        mover_empaque(db, ce['tipo_empaque_id'], ce['cantidad_usada'], 'Reverso',
                      'Lote eliminado', lote['codigo_lote'])
    db.execute("DELETE FROM lote_consumo_empaque WHERE lote_id=?", (lote_id,))

    db.execute("DELETE FROM lote_operarios WHERE lote_id=?", (lote_id,))
    db.execute("DELETE FROM lotes_produccion WHERE id=?", (lote_id,))

    registrar_log(db, 'Eliminar lote', 'Producción',
                  f'Lote {lote["codigo_lote"]} ({lote["producto_nombre"]}) eliminado por {session.get("nombre","")}')
    db.commit()
    flash(f'Lote {lote["codigo_lote"]} eliminado. El stock fue revertido correctamente.', 'success')
    db.close()
    return redirect(url_for('produccion_lista'))

@app.route('/produccion/<int:lote_id>/aprobar-qc', methods=['POST'])
@operario_o_admin_required
def avanzar_fase_lote(lote_id):
    """Único avance posible a nivel de lote: Control Calidad -> Aprobado.
    A partir de ahí el lote queda disponible para sesiones de envasado;
    el resto de la trazabilidad (Envasado/Etiquetado/Almacenado) vive en
    envasado_sesiones, porque un mismo lote puede alimentar varias sesiones
    de productos distintos en días distintos."""
    db = get_db()
    lote = db.execute("SELECT * FROM lotes_produccion WHERE id=?", (lote_id,)).fetchone()
    if not lote:
        flash('Lote no encontrado.', 'danger')
        db.close()
        return redirect(url_for('produccion_lista'))

    fase_actual = lote['fase_actual'] or 'Control Calidad'
    if fase_actual != 'Control Calidad':
        flash('Este lote ya pasó por Control de Calidad.', 'info')
        db.close()
        return redirect(url_for('produccion_detalle', lote_id=lote_id))

    ahora = datetime.now().strftime('%Y-%m-%d %H:%M')
    db.execute("""
        UPDATE lotes_produccion SET fase_actual='Aprobado', fecha_control_calidad=? WHERE id=?
    """, (ahora, lote_id))

    registrar_log(db, 'Aprobar QC', 'Producción',
                  f'Lote {lote["codigo_lote"]} aprobado en Control de Calidad ({session.get("nombre","")})')
    db.commit()
    flash(f'Lote {lote["codigo_lote"]} aprobado — siguiente paso: envasarlo.', 'success')
    db.close()
    return redirect(_destino_seguro(url_for('produccion_detalle', lote_id=lote_id)))

def _destino_seguro(por_defecto):
    destino = request.form.get('next', '')
    return destino if destino.startswith('/') and not destino.startswith('//') else por_defecto

def cerrar_lote(db, lote, motivo, litros_merma, fase=None):
    """Marca el lote como terminado: deja de ofrecerse para envasar y los litros
    que sobraron quedan guardados como merma. No borra nada del lote."""
    ahora = datetime.now().strftime('%Y-%m-%d %H:%M')
    db.execute("""
        UPDATE lotes_produccion SET cerrado=1, fecha_cierre=?, litros_merma=?, motivo_cierre=?, cerrado_por=?,
            fase_actual=COALESCE(?, fase_actual)
        WHERE id=?
    """, (ahora, round(max(0.0, litros_merma), 4), motivo, session.get('nombre', ''), fase, lote['id']))
    registrar_log(db, 'Cerrar lote', 'Producción',
                  f'Lote {lote["codigo_lote"]} cerrado — {motivo} — merma {round(litros_merma, 2)} L ({session.get("nombre","")})')

@app.route('/produccion/<int:lote_id>/cerrar', methods=['POST'])
@operario_o_admin_required
def produccion_cerrar(lote_id):
    db = get_db()
    lote = db.execute("SELECT * FROM lotes_produccion WHERE id=?", (lote_id,)).fetchone()
    if not lote or lote['cerrado']:
        flash('El lote no existe o ya estaba cerrado.', 'info')
        db.close()
        return redirect(_destino_seguro(url_for('produccion_lista')))
    disponibles = litros_disponibles_lote(lote_id, db)
    try:
        litros_merma = float(request.form.get('litros_merma', disponibles))
    except ValueError:
        litros_merma = disponibles
    motivo = request.form.get('motivo') or 'Envasado completo'
    detalle = request.form.get('detalle', '').strip()
    cerrar_lote(db, lote, f'{motivo}{" — " + detalle if detalle else ""}', litros_merma)
    db.commit()
    db.close()
    flash(f'Lote {lote["codigo_lote"]} cerrado. Sobrante guardado como merma: {round(litros_merma, 2)} L.', 'success')
    return redirect(_destino_seguro(url_for('produccion_detalle', lote_id=lote_id)))

@app.route('/produccion/cerrar-varios', methods=['POST'])
@admin_required
def produccion_cerrar_varios():
    """Cierre en bloque de lotes que ya se envasaron y guardaron físicamente pero nunca se
    registraron en el sistema. No suma producto terminado ni descuenta empaques (eso ya
    pasó en la realidad y se corrige con conteo físico); guarda en el motivo los litros
    que el sistema creía disponibles, para no perder el dato."""
    ids = [int(i) for i in request.form.getlist('lote_ids') if i.isdigit()]
    motivo = request.form.get('motivo') or 'Envasado y almacenado sin registrar en el sistema'
    detalle = request.form.get('detalle', '').strip()
    if not ids:
        flash('No marcaste ningún lote para cerrar.', 'warning')
        return redirect(url_for('pendientes'))
    db = get_db()
    cerrados = []
    for lote_id in ids:
        lote = db.execute("SELECT * FROM lotes_produccion WHERE id=?", (lote_id,)).fetchone()
        if not lote or lote['cerrado']:
            continue
        sobrante = litros_disponibles_lote(lote_id, db)
        texto = f'{motivo} — el sistema marcaba {round(sobrante, 2)} L sin registrar'
        if detalle:
            texto += f' — {detalle}'
        cerrar_lote(db, lote, texto, 0)
        cerrados.append(lote['codigo_lote'])
    db.commit()
    db.close()
    flash(f'{len(cerrados)} lote(s) cerrados: {", ".join(cerrados)}. Recuerda ajustar producto terminado y '
          f'empaques con un conteo físico.', 'success')
    return redirect(url_for('pendientes'))

@app.route('/produccion/<int:lote_id>/reabrir', methods=['POST'])
@admin_required
def produccion_reabrir(lote_id):
    db = get_db()
    lote = db.execute("SELECT codigo_lote, motivo_cierre FROM lotes_produccion WHERE id=?", (lote_id,)).fetchone()
    db.execute("UPDATE lotes_produccion SET cerrado=0 WHERE id=?", (lote_id,))
    registrar_log(db, 'Reabrir lote', 'Producción',
                  f'Lote {lote["codigo_lote"]} reabierto (cierre anterior: {lote["motivo_cierre"]}) por {session.get("nombre","")}')
    db.commit()
    db.close()
    flash('Lote reabierto. Los datos del cierre anterior quedan en el registro de actividad.', 'info')
    return redirect(url_for('produccion_detalle', lote_id=lote_id))

@app.route('/produccion/<int:lote_id>/rechazar-qc', methods=['POST'])
@operario_o_admin_required
def rechazar_qc(lote_id):
    """La mezcla no pasó control de calidad: el lote se cierra y todos sus litros quedan como merma."""
    db = get_db()
    lote = db.execute("SELECT * FROM lotes_produccion WHERE id=?", (lote_id,)).fetchone()
    motivo = request.form.get('motivo', '').strip()
    if not lote or (lote['fase_actual'] or 'Control Calidad') != 'Control Calidad':
        flash('Este lote no está pendiente de control de calidad.', 'info')
        db.close()
        return redirect(_destino_seguro(url_for('produccion_lista')))
    if not motivo:
        flash('Escribe por qué la mezcla no es apta.', 'warning')
        db.close()
        return redirect(_destino_seguro(url_for('produccion_detalle', lote_id=lote_id)))
    db.execute("UPDATE lotes_produccion SET fecha_control_calidad=? WHERE id=?",
               (datetime.now().strftime('%Y-%m-%d %H:%M'), lote_id))
    cerrar_lote(db, lote, f'No apto en control de calidad — {motivo}', lote['litros_producidos'] or 0, fase='Rechazado')
    db.commit()
    db.close()
    flash(f'Lote {lote["codigo_lote"]} marcado como NO APTO y cerrado.', 'warning')
    return redirect(_destino_seguro(url_for('produccion_detalle', lote_id=lote_id)))

# ─── Envasado (embotellado) ────────────────────────────────────────────────────

@app.route('/envasado')
def envasado_lista():
    db = get_db()
    filtro_prod = request.args.get('producto', '')
    filtro_fecha = request.args.get('fecha', '')
    filtro_fase = request.args.get('fase', '')
    q = """
        SELECT es.*, p.nombre as producto_nombre, lp.codigo_lote
        FROM envasado_sesiones es
        JOIN productos p ON p.id = es.producto_id
        JOIN lotes_produccion lp ON lp.id = es.lote_id
        WHERE 1=1
    """
    params = []
    if filtro_prod:
        q += " AND es.producto_id=?"; params.append(filtro_prod)
    if filtro_fecha:
        q += " AND es.fecha=?"; params.append(filtro_fecha)
    if filtro_fase:
        q += " AND es.fase_actual=?"; params.append(filtro_fase)
    q += " ORDER BY es.id DESC"
    sesiones = db.execute(q, params).fetchall()
    productos = db.execute("SELECT * FROM productos").fetchall()
    db.close()
    return render_template('envasado_lista.html', sesiones=sesiones, productos=productos,
                           filtro_prod=filtro_prod, filtro_fecha=filtro_fecha, filtro_fase=filtro_fase)

@app.route('/envasado/compatibles/<int:lote_id>')
def productos_compatibles_json(lote_id):
    db = get_db()
    lote = db.execute("""
        SELECT lp.*, p.formula_grupo_id as origen_grupo_id, p.id as origen_producto_id
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE lp.id=?
    """, (lote_id,)).fetchone()
    if not lote:
        db.close()
        return jsonify({'error': 'Lote no encontrado'}), 404

    origen = {'id': lote['origen_producto_id'], 'formula_grupo_id': lote['origen_grupo_id']}
    compatibles = [p for p in db.execute("SELECT * FROM productos").fetchall() if grupo_compatible(p, origen)]

    productos_json = []
    for p in compatibles:
        envases = db.execute(
            "SELECT nombre, stock_actual FROM tipos_empaque WHERE producto_id=? AND categoria='Envase'", (p['id'],)
        ).fetchall()
        productos_json.append({
            'id': p['id'], 'nombre': p['nombre'], 'tamano_envase_ml': p['tamano_envase_ml'],
            'envases': [{'nombre': e['nombre'], 'stock_actual': e['stock_actual']} for e in envases]
        })

    litros_disp = litros_disponibles_lote(lote_id, db)
    tanque = obtener_tanque(db)
    db.close()
    return jsonify({
        'litros_producidos': lote['litros_producidos'] or 0,
        'litros_disponibles': litros_disp,
        'tanque_litros': tanque['litros_actuales'],
        'espacio_tanque': round(CAPACIDAD_TANQUE_ENVASADO_L - tanque['litros_actuales'], 4),
        'productos': productos_json
    })

@app.route('/envasado/nueva', methods=['GET', 'POST'])
@operario_o_admin_required
def envasado_nueva():
    db = get_db()
    tanque = obtener_tanque(db)

    if request.method == 'POST':
        lote_id = int(request.form['lote_id'])
        producto_id = int(request.form['producto_id'])
        fecha = request.form['fecha']
        hora_inicio = request.form.get('hora_inicio', '')
        hora_fin = request.form.get('hora_fin', '')
        litros_agregados = float(request.form['litros_agregados'])
        unidades_envasadas = int(request.form['unidades_envasadas'])
        observaciones = request.form.get('observaciones', '')
        operarios_ids = request.form.getlist('operarios')
        forzar_negativo = es_admin() and request.form.get('forzar_stock_negativo') == 'on'

        lote = db.execute("SELECT * FROM lotes_produccion WHERE id=?", (lote_id,)).fetchone()
        producto = db.execute("SELECT * FROM productos WHERE id=?", (producto_id,)).fetchone()

        if not lote or lote['fase_actual'] != 'Aprobado' or lote['cerrado']:
            flash('El lote no existe, está cerrado o todavía no pasó Control de Calidad.', 'danger')
            db.close()
            return redirect(url_for('envasado_nueva'))

        # 1. Bloqueo de cruce de fórmula en el tanque
        if tanque['litros_actuales'] > 0:
            tanque_producto = db.execute("SELECT * FROM productos WHERE id=?", (tanque['producto_id'],)).fetchone()
            if not grupo_compatible(producto, tanque_producto):
                nombre_tanque = tanque_producto['nombre'] if tanque_producto else 'otro producto'
                flash(f'El tanque de envasado tiene actualmente {tanque["litros_actuales"]} L de {nombre_tanque}. '
                      f'No puedes envasar {producto["nombre"]} sin antes vaciar/limpiar el tanque.', 'danger')
                db.close()
                return redirect(url_for('envasado_nueva'))

        # 2. Litros disponibles en el lote de origen
        disponibles = litros_disponibles_lote(lote_id, db)
        if litros_agregados > disponibles + 0.001:
            flash(f'El lote {lote["codigo_lote"]} solo tiene {disponibles} L disponibles.', 'danger')
            db.close()
            return redirect(url_for('envasado_nueva'))

        # 3. Capacidad del tanque de envasado
        if tanque['litros_actuales'] + litros_agregados > CAPACIDAD_TANQUE_ENVASADO_L + 0.001:
            espacio = round(CAPACIDAD_TANQUE_ENVASADO_L - tanque['litros_actuales'], 4)
            flash(f'El tanque de envasado tiene capacidad para {CAPACIDAD_TANQUE_ENVASADO_L} L. '
                  f'Espacio disponible ahora mismo: {espacio} L.', 'danger')
            db.close()
            return redirect(url_for('envasado_nueva'))

        # 4. Stock de empaques (categoría Envase, detectados automáticamente por producto) suficiente
        envases = db.execute(
            "SELECT id, nombre FROM tipos_empaque WHERE producto_id=? AND categoria='Envase'", (producto_id,)
        ).fetchall()
        deltas = [('tipos_empaque', 'stock_actual', e['id'], unidades_envasadas, e['nombre']) for e in envases]
        faltantes = verificar_stock_suficiente(db, deltas)
        if faltantes and not forzar_negativo:
            db.close()
            flash('No hay empaques suficientes: ' + '; '.join(faltantes) +
                  '. Un administrador puede forzar la operación si el stock está desactualizado.', 'danger')
            return redirect(url_for('envasado_nueva'))

        codigo = generar_codigo_sesion(lote, db)
        unidades_teoricas = int((tanque['litros_actuales'] + litros_agregados) * 1000 / producto['tamano_envase_ml'])
        ahora = datetime.now().strftime('%Y-%m-%d %H:%M')

        db.execute("""
            INSERT INTO envasado_sesiones
            (codigo_sesion, lote_id, producto_id, fecha, hora_inicio, hora_fin,
             litros_agregados, unidades_teoricas, unidades_envasadas, fase_actual, fecha_envasado, observaciones)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (codigo, lote_id, producto_id, fecha, hora_inicio, hora_fin,
              litros_agregados, unidades_teoricas, unidades_envasadas, 'Envasado', ahora, observaciones))
        sesion_id = db.last_id()

        for op_id in operarios_ids:
            db.execute("INSERT OR IGNORE INTO envasado_operarios VALUES (?,?)", (sesion_id, op_id))

        for e in envases:
            db.execute(
                "INSERT INTO envasado_consumo_empaque (envasado_id, tipo_empaque_id, cantidad_usada, fecha) VALUES (?,?,?,?)",
                (sesion_id, e['id'], unidades_envasadas, fecha)
            )
            mover_empaque(db, e['id'], -unidades_envasadas, 'Consumo', 'Envasado', codigo, fecha=fecha)

        recalcular_tanque(db)

        lote_cerrado = False
        if request.form.get('cerrar_lote') == 'on':
            sobrante = litros_disponibles_lote(lote_id, db)
            cerrar_lote(db, lote, f'Envasado completo con la sesión {codigo}', sobrante)
            lote_cerrado = True

        if faltantes:
            registrar_log(db, 'Stock forzado a negativo', 'Envasado',
                          f'Sesión {codigo} — {"; ".join(faltantes)} (forzado por {session.get("nombre","")})')
        registrar_log(db, 'Nueva sesión de envasado', 'Envasado',
                      f'{codigo} — {producto["nombre"]} × {unidades_envasadas} uds ({litros_agregados} L)')
        db.commit()
        flash(f'Sesión {codigo} registrada: {unidades_envasadas} unidades de {producto["nombre"]}.'
              + (f' Lote {lote["codigo_lote"]} cerrado.' if lote_cerrado else '')
              + ' Siguiente paso: etiquetar y guardar en producto terminado (puede ser por partes).', 'success')
        db.close()
        return redirect(url_for('envasado_detalle', sesion_id=sesion_id))

    lotes_disponibles = []
    for lote in db.execute("""
        SELECT lp.*, p.nombre as producto_nombre
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE lp.fase_actual='Aprobado' AND COALESCE(lp.cerrado, 0)=0
        ORDER BY lp.id DESC
    """).fetchall():
        disp = litros_disponibles_lote(lote['id'], db)
        if disp > 0.001:
            fila = {k: lote[k] for k in lote.keys()}
            fila['litros_disponibles'] = disp
            lotes_disponibles.append(fila)

    tanque_producto = None
    if tanque['producto_id']:
        tanque_producto = db.execute("SELECT * FROM productos WHERE id=?", (tanque['producto_id'],)).fetchone()

    operarios = db.execute("SELECT * FROM operarios WHERE activo=1 ORDER BY nombre").fetchall()
    hoy = date.today().isoformat()
    db.close()
    lote_sel = request.args.get('lote', type=int)
    if not lote_sel and len(lotes_disponibles) == 1:
        lote_sel = lotes_disponibles[0]['id']
    return render_template('envasado_nueva.html', lotes=lotes_disponibles, tanque=tanque,
                           lote_sel=lote_sel, ahora_hora=datetime.now().strftime('%H:%M'),
                           tanque_producto=tanque_producto, operarios=operarios, hoy=hoy,
                           capacidad=CAPACIDAD_TANQUE_ENVASADO_L, es_admin=es_admin())

@app.route('/envasado/<int:sesion_id>')
def envasado_detalle(sesion_id):
    db = get_db()
    sesion = db.execute("""
        SELECT es.*, p.nombre as producto_nombre, p.tamano_envase_ml, lp.codigo_lote
        FROM envasado_sesiones es
        JOIN productos p ON p.id=es.producto_id
        JOIN lotes_produccion lp ON lp.id=es.lote_id
        WHERE es.id=?
    """, (sesion_id,)).fetchone()
    if not sesion:
        flash('Sesión no encontrada.', 'danger')
        db.close()
        return redirect(url_for('envasado_lista'))

    operarios = db.execute("""
        SELECT o.nombre, o.cargo FROM envasado_operarios eo
        JOIN operarios o ON o.id=eo.operario_id WHERE eo.envasado_id=?
    """, (sesion_id,)).fetchall()

    empaques = db.execute("""
        SELECT te.nombre, te.categoria, ce.cantidad_usada
        FROM envasado_consumo_empaque ce JOIN tipos_empaque te ON te.id=ce.tipo_empaque_id
        WHERE ce.envasado_id=?
    """, (sesion_id,)).fetchall()

    avances = db.execute(
        "SELECT * FROM envasado_avances WHERE envasado_id=? ORDER BY id DESC", (sesion_id,)
    ).fetchall()

    db.close()
    return render_template('envasado_detalle.html',
        sesion=sesion, operarios=operarios, empaques=empaques,
        est=estado_sesion(sesion), avances=avances,
        es_operario_o_admin=es_operario_o_admin(), es_admin=es_admin(),
    )

def estado_sesion(s):
    """Dónde quedó una sesión de envasado, en unidades. Las etiquetadas/almacenadas
    son acumulados de todos los avances parciales registrados."""
    envasadas = s['unidades_envasadas'] or 0
    etiquetadas = s['unidades_etiquetadas'] or 0
    almacenadas = s['unidades_almacenadas'] or 0
    merma = s['unidades_merma'] or 0
    por_etiquetar = max(0, envasadas - etiquetadas - merma)
    por_almacenar = max(0, etiquetadas - almacenadas)
    if por_etiquetar == 0 and por_almacenar == 0:
        fase = 'Almacenado'
    elif etiquetadas or almacenadas or merma:
        fase = 'Etiquetado'
    else:
        fase = 'Envasado'
    return {
        'envasadas': envasadas, 'etiquetadas': etiquetadas, 'almacenadas': almacenadas,
        'merma': merma, 'por_etiquetar': por_etiquetar, 'por_almacenar': por_almacenar,
        'fase': fase, 'terminada': fase == 'Almacenado',
        'pct': round(100 * (almacenadas + merma) / envasadas) if envasadas else 100,
    }

def etiquetas_a_descontar(db, producto_id):
    """Una etiqueta por cada nombre distinto (frontal, trasera…). Si hay varios
    registros con el mismo nombre (duplicados), se descuenta del que tiene más stock."""
    elegidas = {}
    for e in db.execute(
        "SELECT id, nombre, stock_actual FROM tipos_empaque WHERE producto_id=? AND categoria='Etiqueta' ORDER BY id",
        (producto_id,)
    ).fetchall():
        clave = (e['nombre'] or '').strip().lower()
        if clave not in elegidas or (e['stock_actual'] or 0) > (elegidas[clave]['stock_actual'] or 0):
            elegidas[clave] = e
    return list(elegidas.values())

def _entero(valor):
    valor = (valor or '').strip()
    return int(valor) if valor.isdigit() else 0

@app.route('/envasado/<int:sesion_id>/avance', methods=['POST'])
@operario_o_admin_required
def envasado_avance(sesion_id):
    """Registra lo que se etiquetó / guardó / dañó HOY de una sesión. Se puede
    llamar las veces que haga falta hasta completar todas las unidades envasadas."""
    destino = request.form.get('next') or url_for('envasado_detalle', sesion_id=sesion_id)
    if not destino.startswith('/'):
        destino = url_for('envasado_detalle', sesion_id=sesion_id)
    db = get_db()
    sesion = db.execute("SELECT * FROM envasado_sesiones WHERE id=?", (sesion_id,)).fetchone()
    if not sesion:
        flash('Sesión no encontrada.', 'danger')
        db.close()
        return redirect(url_for('envasado_lista'))

    est = estado_sesion(sesion)
    etiquetadas = _entero(request.form.get('etiquetadas'))
    almacenadas = _entero(request.form.get('almacenadas'))
    merma = _entero(request.form.get('merma'))
    observaciones = request.form.get('observaciones', '').strip()

    if etiquetadas + almacenadas + merma == 0:
        flash('Escribe cuántas unidades etiquetaste, guardaste en producto terminado o se dañaron.', 'warning')
        db.close()
        return redirect(destino)
    if etiquetadas + merma > est['por_etiquetar']:
        flash(f'Solo quedan {est["por_etiquetar"]} unidades por etiquetar en {sesion["codigo_sesion"]} '
              f'(escribiste {etiquetadas} etiquetadas + {merma} dañadas).', 'danger')
        db.close()
        return redirect(destino)
    if almacenadas > est['por_almacenar'] + etiquetadas:
        flash(f'Solo puedes guardar unidades ya etiquetadas: hay {est["por_almacenar"] + etiquetadas} disponibles.', 'danger')
        db.close()
        return redirect(destino)

    if etiquetadas:
        etiquetas = etiquetas_a_descontar(db, sesion['producto_id'])
        forzar_negativo = es_admin() and request.form.get('forzar_stock_negativo') == 'on'
        faltantes = verificar_stock_suficiente(
            db, [('tipos_empaque', 'stock_actual', e['id'], etiquetadas, e['nombre']) for e in etiquetas])
        if faltantes and not forzar_negativo:
            flash('No hay etiquetas suficientes: ' + '; '.join(faltantes) +
                  '. Un administrador puede forzar la operación desde el detalle de la sesión.', 'danger')
            db.close()
            return redirect(destino)
        for etiqueta in etiquetas:
            db.execute(
                "INSERT INTO envasado_consumo_empaque (envasado_id, tipo_empaque_id, cantidad_usada, fecha) VALUES (?,?,?,?)",
                (sesion_id, etiqueta['id'], etiquetadas, date.today().isoformat()))
            mover_empaque(db, etiqueta['id'], -etiquetadas, 'Consumo', 'Etiquetado', sesion['codigo_sesion'])
        if faltantes:
            registrar_log(db, 'Stock forzado a negativo', 'Envasado',
                          f'{sesion["codigo_sesion"]} — {"; ".join(faltantes)} (forzado por {session.get("nombre","")})')

    hoy = date.today().isoformat()
    if almacenadas:
        # Lo guardado entra al inventario de producto terminado
        db.execute("""
            INSERT INTO movimientos_producto (producto_id, tipo, cantidad, fecha, motivo, referencia, responsable)
            VALUES (?,?,?,?,?,?,?)
        """, (sesion['producto_id'], 'Entrada', almacenadas, hoy, 'Producción',
              sesion['codigo_sesion'], session.get('nombre', '')))
        db.execute("UPDATE productos SET stock_actual = stock_actual + ? WHERE id=?",
                   (almacenadas, sesion['producto_id']))

    db.execute("""
        INSERT INTO envasado_avances (envasado_id, fecha, etiquetadas, almacenadas, merma, usuario, observaciones)
        VALUES (?,?,?,?,?,?,?)
    """, (sesion_id, hoy, etiquetadas, almacenadas, merma, session.get('nombre', ''), observaciones))

    nuevo = {k: sesion[k] for k in sesion.keys()}
    nuevo['unidades_etiquetadas'] = (sesion['unidades_etiquetadas'] or 0) + etiquetadas
    nuevo['unidades_almacenadas'] = (sesion['unidades_almacenadas'] or 0) + almacenadas
    nuevo['unidades_merma'] = (sesion['unidades_merma'] or 0) + merma
    nuevo_est = estado_sesion(nuevo)
    ahora = datetime.now().strftime('%Y-%m-%d %H:%M')
    db.execute("""
        UPDATE envasado_sesiones SET
            unidades_etiquetadas=?, unidades_almacenadas=?, unidades_merma=?, fase_actual=?,
            fecha_etiquetado=COALESCE(fecha_etiquetado, ?), fecha_almacenamiento=?
        WHERE id=?
    """, (nuevo['unidades_etiquetadas'], nuevo['unidades_almacenadas'], nuevo['unidades_merma'],
          nuevo_est['fase'], ahora if (etiquetadas or merma) else None,
          ahora if nuevo_est['terminada'] else sesion['fecha_almacenamiento'],
          sesion_id))

    partes = []
    if etiquetadas: partes.append(f'{etiquetadas} etiquetadas')
    if almacenadas: partes.append(f'{almacenadas} a producto terminado')
    if merma: partes.append(f'{merma} dañadas')
    registrar_log(db, 'Avance de envasado', 'Envasado',
                  f'{sesion["codigo_sesion"]} — {", ".join(partes)} ({session.get("nombre","")})')
    db.commit()
    db.close()
    if nuevo_est['terminada']:
        flash(f'{sesion["codigo_sesion"]} terminada: {", ".join(partes)}. Todas las unidades quedaron registradas.', 'success')
    else:
        flash(f'Avance guardado en {sesion["codigo_sesion"]}: {", ".join(partes)}. '
              f'Faltan {nuevo_est["por_etiquetar"]} por etiquetar y {nuevo_est["por_almacenar"]} por guardar.', 'success')
    return redirect(destino)

@app.route('/envasado/<int:sesion_id>/editar', methods=['GET', 'POST'])
@admin_required
def envasado_editar(sesion_id):
    db = get_db()
    sesion = db.execute("""
        SELECT es.*, p.nombre as producto_nombre FROM envasado_sesiones es
        JOIN productos p ON p.id=es.producto_id WHERE es.id=?
    """, (sesion_id,)).fetchone()
    if not sesion:
        flash('Sesión no encontrada.', 'danger')
        db.close()
        return redirect(url_for('envasado_lista'))

    if request.method == 'POST':
        nuevos_litros = float(request.form.get('litros_agregados', sesion['litros_agregados']))
        nuevas_unidades = int(request.form.get('unidades_envasadas', sesion['unidades_envasadas']))
        nueva_fecha = request.form.get('fecha', sesion['fecha'])
        nueva_hora = request.form.get('hora_inicio', sesion['hora_inicio'])
        nuevas_obs = request.form.get('observaciones', sesion['observaciones'])

        ya_procesadas = (sesion['unidades_etiquetadas'] or 0) + (sesion['unidades_merma'] or 0)
        if nuevas_unidades < ya_procesadas:
            flash(f'No puedes dejar {nuevas_unidades} unidades envasadas: ya se registraron {ya_procesadas} '
                  f'entre etiquetadas y dañadas.', 'danger')
            db.close()
            return redirect(url_for('envasado_editar', sesion_id=sesion_id))

        cambio = {k: sesion[k] for k in sesion.keys()}
        cambio['unidades_envasadas'] = nuevas_unidades
        db.execute("""
            UPDATE envasado_sesiones
            SET litros_agregados=?, unidades_envasadas=?, fecha=?, hora_inicio=?, observaciones=?, fase_actual=?
            WHERE id=?
        """, (nuevos_litros, nuevas_unidades, nueva_fecha, nueva_hora, nuevas_obs,
              estado_sesion(cambio)['fase'], sesion_id))

        # Si cambiaron las unidades envasadas, ajustar también los envases/tapas consumidos
        if nuevas_unidades != sesion['unidades_envasadas']:
            for ce in db.execute("""
                SELECT ce.id, ce.tipo_empaque_id, ce.cantidad_usada
                FROM envasado_consumo_empaque ce JOIN tipos_empaque te ON te.id=ce.tipo_empaque_id
                WHERE ce.envasado_id=? AND te.categoria='Envase'
            """, (sesion_id,)).fetchall():
                diferencia = nuevas_unidades - ce['cantidad_usada']
                db.execute("UPDATE envasado_consumo_empaque SET cantidad_usada=? WHERE id=?",
                           (nuevas_unidades, ce['id']))
                mover_empaque(db, ce['tipo_empaque_id'], -diferencia, 'Ajuste',
                              'Edición de sesión de envasado', sesion['codigo_sesion'])

        recalcular_tanque(db)
        registrar_log(db, 'Editar sesión de envasado', 'Envasado',
                      f'{sesion["codigo_sesion"]} editada por {session.get("nombre","")}')
        db.commit()
        flash('Sesión actualizada. El estado del tanque se recalculó automáticamente.', 'success')
        db.close()
        return redirect(url_for('envasado_detalle', sesion_id=sesion_id))

    db.close()
    return render_template('envasado_editar.html', sesion=sesion)

@app.route('/envasado/<int:sesion_id>/eliminar', methods=['POST'])
@admin_required
def envasado_eliminar(sesion_id):
    db = get_db()
    sesion = db.execute("SELECT * FROM envasado_sesiones WHERE id=?", (sesion_id,)).fetchone()
    if not sesion:
        flash('Sesión no encontrada.', 'danger')
        db.close()
        return redirect(url_for('envasado_lista'))

    for ce in db.execute(
        "SELECT tipo_empaque_id, cantidad_usada FROM envasado_consumo_empaque WHERE envasado_id=?", (sesion_id,)
    ).fetchall():
        mover_empaque(db, ce['tipo_empaque_id'], ce['cantidad_usada'], 'Reverso',
                      'Sesión de envasado eliminada', sesion['codigo_sesion'])
    db.execute("DELETE FROM envasado_consumo_empaque WHERE envasado_id=?", (sesion_id,))
    db.execute("DELETE FROM envasado_operarios WHERE envasado_id=?", (sesion_id,))
    # Antes de quitar la sesión, copiar cada avance al registro de actividad para no perder el dato
    for a in db.execute("SELECT * FROM envasado_avances WHERE envasado_id=? ORDER BY id", (sesion_id,)).fetchall():
        registrar_log(db, 'Avance de sesión eliminada', 'Envasado',
                      f'{sesion["codigo_sesion"]} — {a["fecha"]}: {a["etiquetadas"]} etiquetadas, '
                      f'{a["almacenadas"]} guardadas, {a["merma"]} dañadas — {a["usuario"]}'
                      f'{" — " + a["observaciones"] if a["observaciones"] else ""}')
    db.execute("DELETE FROM envasado_avances WHERE envasado_id=?", (sesion_id,))

    # Revertir exactamente lo que esta sesión acreditó al producto terminado (incluye avances
    # parciales). Se deja un movimiento de reverso en vez de borrar el historial.
    acreditado = db.execute(
        "SELECT COALESCE(SUM(cantidad),0) as t FROM movimientos_producto WHERE motivo='Producción' AND tipo='Entrada' AND referencia=?",
        (sesion['codigo_sesion'],)
    ).fetchone()['t']
    if acreditado:
        db.execute("UPDATE productos SET stock_actual = stock_actual - ? WHERE id=?",
                   (acreditado, sesion['producto_id']))
        db.execute("""
            INSERT INTO movimientos_producto (producto_id, tipo, cantidad, fecha, motivo, referencia, responsable)
            VALUES (?,?,?,?,?,?,?)
        """, (sesion['producto_id'], 'Salida', acreditado, date.today().isoformat(),
              'Reverso sesión eliminada', sesion['codigo_sesion'], session.get('nombre', '')))

    lote_id = sesion['lote_id']
    db.execute("DELETE FROM envasado_sesiones WHERE id=?", (sesion_id,))

    recalcular_tanque(db)
    registrar_log(db, 'Eliminar sesión de envasado', 'Envasado',
                  f'{sesion["codigo_sesion"]} eliminada por {session.get("nombre","")}')
    db.commit()
    flash(f'Sesión {sesion["codigo_sesion"]} eliminada. El stock y el tanque se recalcularon.', 'success')
    db.close()
    return redirect(url_for('produccion_detalle', lote_id=lote_id))

@app.route('/envasado/tanque/vaciar', methods=['POST'])
@operario_o_admin_required
def envasado_tanque_vaciar():
    if request.form.get('confirmar') != 'on':
        flash('Debes confirmar que el tanque fue vaciado y limpiado físicamente.', 'warning')
        return redirect(url_for('envasado_nueva'))
    db = get_db()
    ahora = datetime.now().strftime('%Y-%m-%d %H:%M')
    db.execute(
        "INSERT INTO envasado_tanque_eventos (tipo, fecha_hora, usuario, observaciones) VALUES ('vaciado', ?, ?, ?)",
        (ahora, session.get('nombre', ''), request.form.get('observaciones', ''))
    )
    recalcular_tanque(db)
    registrar_log(db, 'Vaciar tanque de envasado', 'Envasado', f'Confirmado por {session.get("nombre","")}')
    db.commit()
    db.close()
    flash('Tanque de envasado registrado como vacío/limpio.', 'success')
    return redirect(url_for('envasado_nueva'))

# ─── Inventario Materias Primas ────────────────────────────────────────────────

@app.route('/inventario/mp')
def inventario_mp():
    db = get_db()
    mps = db.execute("SELECT * FROM materias_primas WHERE activo=1 ORDER BY nombre").fetchall()
    db.close()
    return render_template('inventario_mp.html', mps=mps)

@app.route('/inventario/mp/ajuste', methods=['POST'])
@admin_required
def ajuste_mp():
    db = get_db()
    mp_id = request.form['mp_id']
    nuevo_stock = float(request.form['nuevo_stock'])
    mp = db.execute("SELECT nombre, stock_actual FROM materias_primas WHERE id=?", (mp_id,)).fetchone()
    # El ajuste es un conteo físico: queda en el kardex y sirve de punto de partida de la conciliación
    mover_mp(db, mp_id, nuevo_stock - (mp['stock_actual'] or 0), 'Ajuste', 'Conteo físico', siempre=True)
    registrar_log(db, 'Ajuste stock', 'Inventario MP', f'{mp["nombre"]}: {mp["stock_actual"]} → {nuevo_stock}')
    db.commit()
    flash('Stock actualizado.', 'success')
    db.close()
    return redirect(url_for('inventario_mp'))

@app.route('/inventario/mp/nueva', methods=['POST'])
@admin_required
def nueva_mp():
    db = get_db()
    nombre = request.form['nombre']
    unidad = request.form['unidad']
    stock_minimo = float(request.form.get('stock_minimo', 5))
    db.execute("INSERT INTO materias_primas (nombre, unidad, stock_minimo) VALUES (?,?,?)",
               (nombre, unidad, stock_minimo))
    registrar_log(db, 'Nueva MP', 'Inventario MP', f'{nombre} ({unidad})')
    db.commit()
    flash('Materia prima agregada.', 'success')
    db.close()
    return redirect(url_for('inventario_mp'))

# ─── Inventario Empaques ───────────────────────────────────────────────────────

@app.route('/inventario/empaques')
def inventario_empaques():
    db = get_db()
    empaques = db.execute("""
        SELECT te.*, p.nombre as producto_nombre
        FROM tipos_empaque te LEFT JOIN productos p ON p.id=te.producto_id
        ORDER BY p.nombre, te.nombre
    """).fetchall()
    productos = db.execute("SELECT * FROM productos").fetchall()
    movimientos = db.execute("""
        SELECT m.*, te.nombre as empaque_nombre
        FROM movimientos_empaque m JOIN tipos_empaque te ON te.id = m.tipo_empaque_id
        ORDER BY m.id DESC LIMIT 50
    """).fetchall()
    hoy = date.today().isoformat()
    db.close()
    return render_template('inventario_empaques.html', empaques=empaques, productos=productos,
                           movimientos=movimientos, categorias=CATEGORIAS_EMPAQUE, hoy=hoy)

@app.route('/inventario/empaques/movimiento', methods=['POST'])
@admin_required
def movimiento_empaque():
    """Entrada (llega mercancía) o salida (sale mercancía, merma, daño…) de empaques."""
    db = get_db()
    emp_id = int(request.form['emp_id'])
    tipo = request.form.get('tipo')
    cantidad = int(request.form['cantidad'])
    emp = db.execute("SELECT nombre, stock_actual FROM tipos_empaque WHERE id=?", (emp_id,)).fetchone()
    if not emp or tipo not in ('Entrada', 'Salida') or cantidad <= 0:
        flash('Movimiento inválido: revisa el empaque, el tipo y que la cantidad sea mayor que 0.', 'danger')
        db.close()
        return redirect(url_for('inventario_empaques'))
    forzar_negativo = request.form.get('forzar_stock_negativo') == 'on'
    if tipo == 'Salida' and cantidad > emp['stock_actual'] and not forzar_negativo:
        flash(f'Stock insuficiente. Solo hay {emp["stock_actual"]} uds de {emp["nombre"]}. '
              f'Si el stock del sistema está desactualizado, marca "Permitir stock negativo" o haz un ajuste.', 'danger')
        db.close()
        return redirect(url_for('inventario_empaques'))
    delta = cantidad if tipo == 'Entrada' else -cantidad
    mover_empaque(db, emp_id, delta, tipo,
                  request.form.get('motivo') or tipo,
                  request.form.get('referencia', ''),
                  request.form.get('observaciones', ''),
                  fecha=request.form.get('fecha') or None)
    signo = '+' if delta > 0 else ''
    registrar_log(db, f'{tipo} empaque', 'Empaques', f'{signo}{delta} {emp["nombre"]}')
    db.commit()
    flash(f'{tipo} registrada: {signo}{delta} {emp["nombre"]}.', 'success')
    db.close()
    return redirect(url_for('inventario_empaques'))

@app.route('/inventario/empaques/ajuste', methods=['POST'])
@admin_required
def ajuste_empaque():
    db = get_db()
    emp_id = request.form['emp_id']
    nuevo_stock = int(request.form['nuevo_stock'])
    emp = db.execute("SELECT nombre, stock_actual FROM tipos_empaque WHERE id=?", (emp_id,)).fetchone()
    # El ajuste (conteo físico) queda en el kardex como la diferencia contra el stock del sistema
    mover_empaque(db, emp_id, nuevo_stock - emp['stock_actual'], 'Ajuste',
                  'Conteo físico', observaciones=request.form.get('observaciones', ''), siempre=True)
    registrar_log(db, 'Ajuste stock', 'Empaques', f'{emp["nombre"]}: {emp["stock_actual"]} → {nuevo_stock}')
    db.commit()
    flash('Stock de empaque actualizado.', 'success')
    db.close()
    return redirect(url_for('inventario_empaques'))

@app.route('/inventario/empaques/nuevo', methods=['POST'])
@admin_required
def nuevo_empaque():
    db = get_db()
    nombre = request.form['nombre']
    producto_id = request.form.get('producto_id') or None
    stock_minimo = int(request.form.get('stock_minimo', 100))
    categoria = request.form.get('categoria')
    if categoria not in CATEGORIAS_EMPAQUE:
        categoria = 'Etiqueta' if 'etiqueta' in nombre.lower() else 'Envase'
    db.execute("INSERT INTO tipos_empaque (nombre, producto_id, stock_minimo, categoria) VALUES (?,?,?,?)",
               (nombre, producto_id, stock_minimo, categoria))
    registrar_log(db, 'Nuevo empaque', 'Empaques', f'{nombre} ({categoria})')
    db.commit()
    flash('Empaque agregado.', 'success')
    db.close()
    return redirect(url_for('inventario_empaques'))

@app.route('/inventario/empaques/<int:emp_id>/editar', methods=['POST'])
@admin_required
def editar_empaque(emp_id):
    """Cambia nombre, producto, categoría (cuándo se descuenta) y mínimo. El stock solo cambia por movimientos."""
    db = get_db()
    categoria = request.form.get('categoria')
    if categoria not in CATEGORIAS_EMPAQUE:
        flash('Categoría inválida.', 'danger')
        db.close()
        return redirect(url_for('inventario_empaques'))
    nombre = request.form['nombre'].strip()
    producto_id = request.form.get('producto_id') or None
    db.execute("UPDATE tipos_empaque SET nombre=?, producto_id=?, categoria=?, stock_minimo=? WHERE id=?",
               (nombre, producto_id, categoria, int(request.form.get('stock_minimo', 100)), emp_id))
    registrar_log(db, 'Editar empaque', 'Empaques', f'{nombre} — {categoria}, producto #{producto_id or "General"}')
    db.commit()
    flash('Empaque actualizado.', 'success')
    db.close()
    return redirect(url_for('inventario_empaques'))

# ─── Conciliación de inventario (materia prima y empaques) ────────────────────

def _ultimo_conteo(db, tabla, columna_id, item_id):
    marcas = ','.join('?' * len(MOTIVOS_CONTEO))
    return db.execute(f"""
        SELECT fecha, stock_resultante FROM {tabla}
        WHERE {columna_id}=? AND tipo='Ajuste' AND motivo IN ({marcas})
        ORDER BY fecha DESC, id DESC LIMIT 1
    """, (item_id, *MOTIVOS_CONTEO)).fetchone()

def conciliar_mp(db, mp):
    """Debería haber = último conteo físico + compras − consumos en producción,
    contando solo lo fechado DESPUÉS del conteo (lo del mismo día se asume ya contado)."""
    conteo = _ultimo_conteo(db, 'movimientos_mp', 'materia_prima_id', mp['id'])
    desde = conteo['fecha'] if conteo else '0000-00-00'
    detalle = []
    for c in db.execute("""
        SELECT fecha, cantidad, unidad, proveedor, numero_factura FROM compras_mp
        WHERE materia_prima_id=? AND fecha > ? ORDER BY fecha, id
    """, (mp['id'], desde)).fetchall():
        conv = convertir_unidad(c['cantidad'], c['unidad'], mp['unidad'])
        detalle.append({'fecha': c['fecha'], 'tipo': 'Compra', 'cantidad': conv if conv is not None else c['cantidad'],
                        'texto': f'{c["cantidad"]} {c["unidad"]} · {c["proveedor"] or "sin proveedor"}'
                                 f'{" · " + c["numero_factura"] if c["numero_factura"] else ""}'})
    for c in db.execute("""
        SELECT lp.fecha_produccion as fecha, lp.codigo_lote, lc.cantidad_usada
        FROM lote_consumo_mp lc JOIN lotes_produccion lp ON lp.id=lc.lote_id
        WHERE lc.materia_prima_id=? AND lp.fecha_produccion > ? ORDER BY lp.fecha_produccion, lp.id
    """, (mp['id'], desde)).fetchall():
        detalle.append({'fecha': c['fecha'], 'tipo': 'Consumo', 'cantidad': -c['cantidad_usada'],
                        'texto': f'Mezcla {c["codigo_lote"]}'})
    return _resumen_conciliacion(mp, conteo, detalle, mp['unidad'])

def conciliar_empaque(db, emp):
    conteo = _ultimo_conteo(db, 'movimientos_empaque', 'tipo_empaque_id', emp['id'])
    desde = conteo['fecha'] if conteo else '0000-00-00'
    detalle = []
    for c in db.execute("""
        SELECT fecha, cantidad, proveedor, numero_factura FROM compras_empaque
        WHERE tipo_empaque_id=? AND fecha > ? ORDER BY fecha, id
    """, (emp['id'], desde)).fetchall():
        detalle.append({'fecha': c['fecha'], 'tipo': 'Compra', 'cantidad': c['cantidad'],
                        'texto': f'{c["proveedor"] or "sin proveedor"}'
                                 f'{" · " + c["numero_factura"] if c["numero_factura"] else ""}'})
    for c in db.execute("""
        SELECT COALESCE(ce.fecha, es.fecha) as fecha, es.codigo_sesion, ce.cantidad_usada
        FROM envasado_consumo_empaque ce JOIN envasado_sesiones es ON es.id=ce.envasado_id
        WHERE ce.tipo_empaque_id=? AND COALESCE(ce.fecha, es.fecha) > ?
        ORDER BY COALESCE(ce.fecha, es.fecha), ce.id
    """, (emp['id'], desde)).fetchall():
        detalle.append({'fecha': c['fecha'], 'tipo': 'Consumo', 'cantidad': -c['cantidad_usada'],
                        'texto': f'Envasado/etiquetado {c["codigo_sesion"]}'})
    for c in db.execute("""
        SELECT lp.fecha_produccion as fecha, lp.codigo_lote, lc.cantidad_usada
        FROM lote_consumo_empaque lc JOIN lotes_produccion lp ON lp.id=lc.lote_id
        WHERE lc.tipo_empaque_id=? AND lp.fecha_produccion > ?
    """, (emp['id'], desde)).fetchall():
        detalle.append({'fecha': c['fecha'], 'tipo': 'Consumo', 'cantidad': -c['cantidad_usada'],
                        'texto': f'Lote {c["codigo_lote"]} (registro antiguo)'})
    # Entradas y salidas manuales (las compras y consumos ya se cuentan arriba desde su tabla)
    for m in db.execute("""
        SELECT fecha, tipo, cantidad, motivo, referencia FROM movimientos_empaque
        WHERE tipo_empaque_id=? AND tipo IN ('Entrada', 'Salida') AND COALESCE(motivo, '') != 'Compra' AND fecha > ?
        ORDER BY fecha, id
    """, (emp['id'], desde)).fetchall():
        detalle.append({'fecha': m['fecha'], 'tipo': m['tipo'], 'cantidad': m['cantidad'],
                        'texto': f'{m["motivo"] or ""}{" · " + m["referencia"] if m["referencia"] else ""}'})
    return _resumen_conciliacion(emp, conteo, detalle, 'uds')

def _resumen_conciliacion(item, conteo, detalle, unidad):
    detalle.sort(key=lambda d: d['fecha'] or '')
    base = conteo['stock_resultante'] if conteo else 0
    compras = sum(d['cantidad'] for d in detalle if d['tipo'] == 'Compra')
    consumos = -sum(d['cantidad'] for d in detalle if d['tipo'] == 'Consumo')
    manuales = sum(d['cantidad'] for d in detalle if d['tipo'] in ('Entrada', 'Salida'))
    esperado = round(base + compras - consumos + manuales, 4)
    sistema = item['stock_actual'] or 0
    return {
        'id': item['id'], 'nombre': item['nombre'], 'unidad': unidad,
        'conteo_fecha': conteo['fecha'] if conteo else None, 'base': base,
        'compras': round(compras, 4), 'consumos': round(consumos, 4), 'manuales': round(manuales, 4),
        'esperado': esperado, 'sistema': sistema, 'diferencia': round(sistema - esperado, 4),
        'detalle': detalle, 'producto': item['producto_nombre'] if 'producto_nombre' in item.keys() else None,
    }

@app.route('/inventario/conciliacion')
def conciliacion():
    db = get_db()
    mps = [conciliar_mp(db, m) for m in
           db.execute("SELECT * FROM materias_primas WHERE activo=1 ORDER BY nombre").fetchall()]
    emps = [conciliar_empaque(db, e) for e in db.execute("""
        SELECT te.*, p.nombre as producto_nombre
        FROM tipos_empaque te LEFT JOIN productos p ON p.id=te.producto_id
        ORDER BY p.nombre, te.nombre
    """).fetchall()]
    db.close()
    return render_template('conciliacion.html', mps=mps, emps=emps,
                           hoy=date.today().isoformat(), es_admin=es_admin())

@app.route('/inventario/conciliacion', methods=['POST'])
@admin_required
def conciliacion_guardar():
    """Guarda el conteo físico: ajusta el stock al valor contado y deja el ajuste en el
    kardex (motivo 'Conciliación'). Ese conteo es el nuevo punto de partida."""
    fecha = request.form.get('fecha') or date.today().isoformat()
    obs = request.form.get('observaciones', '').strip()
    db = get_db()
    ajustados = []

    def _leer(nombre):
        valor = request.form.get(nombre, '').strip().replace(',', '.')
        if valor == '':
            return None
        try:
            return float(valor)
        except ValueError:
            return None

    for mp in db.execute("SELECT * FROM materias_primas WHERE activo=1").fetchall():
        fisico = _leer(f'mp_{mp["id"]}')
        if fisico is None:
            continue
        r = conciliar_mp(db, mp)
        mover_mp(db, mp['id'], fisico - (mp['stock_actual'] or 0), 'Ajuste', 'Conciliación', fecha=fecha, siempre=True,
                 observaciones=f'Debería haber {r["esperado"]} {mp["unidad"]}, sistema {mp["stock_actual"]}, contado {fisico}'
                               f'{" — " + obs if obs else ""}')
        ajustados.append(f'{mp["nombre"]}: {mp["stock_actual"]} → {fisico} {mp["unidad"]}')

    for emp in db.execute("SELECT * FROM tipos_empaque").fetchall():
        fisico = _leer(f'emp_{emp["id"]}')
        if fisico is None:
            continue
        fisico = int(round(fisico))
        r = conciliar_empaque(db, emp)
        mover_empaque(db, emp['id'], fisico - (emp['stock_actual'] or 0), 'Ajuste', 'Conciliación', fecha=fecha, siempre=True,
                      observaciones=f'Debería haber {r["esperado"]}, sistema {emp["stock_actual"]}, contado {fisico}'
                                    f'{" — " + obs if obs else ""}')
        ajustados.append(f'{emp["nombre"]}: {emp["stock_actual"]} → {fisico} uds')

    if not ajustados:
        flash('No escribiste ningún conteo físico.', 'warning')
        db.close()
        return redirect(url_for('conciliacion'))
    for linea in ajustados:
        registrar_log(db, 'Conciliación', 'Inventario', f'{fecha} — {linea}')
    db.commit()
    db.close()
    flash(f'Conteo guardado para {len(ajustados)} ítems con fecha {fecha}. Desde ahí parte la próxima conciliación.', 'success')
    return redirect(url_for('conciliacion'))

# ─── Inventario de Producto Terminado ──────────────────────────────────────────

@app.route('/inventario/productos')
def inventario_productos():
    db = get_db()
    productos = db.execute("SELECT * FROM productos ORDER BY nombre").fetchall()
    movimientos = db.execute("""
        SELECT m.*, p.nombre as producto_nombre
        FROM movimientos_producto m JOIN productos p ON p.id = m.producto_id
        ORDER BY m.id DESC LIMIT 30
    """).fetchall()
    hoy = date.today().isoformat()
    db.close()
    return render_template('inventario_productos.html', productos=productos,
                           movimientos=movimientos, hoy=hoy)

@app.route('/inventario/productos/ajuste', methods=['POST'])
@admin_required
def ajuste_producto():
    db = get_db()
    prod_id = int(request.form['producto_id'])
    nuevo_stock = int(request.form['nuevo_stock'])
    prod = db.execute("SELECT nombre FROM productos WHERE id=?", (prod_id,)).fetchone()
    db.execute("UPDATE productos SET stock_actual=? WHERE id=?", (nuevo_stock, prod_id))
    registrar_log(db, 'Ajuste stock producto', 'Inventario Producto', f'{prod["nombre"]} → {nuevo_stock}')
    db.commit()
    flash('Stock de producto ajustado correctamente.', 'success')
    db.close()
    return redirect(url_for('inventario_productos'))

@app.route('/inventario/productos/entrada', methods=['POST'])
@admin_required
def entrada_producto():
    db = get_db()
    prod_id = int(request.form['producto_id'])
    cantidad = int(request.form['cantidad'])
    db.execute("""
        INSERT INTO movimientos_producto (producto_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones)
        VALUES (?,?,?,?,?,?,?,?)
    """, (prod_id, 'Entrada', cantidad,
          request.form['fecha'],
          request.form.get('motivo', 'Ajuste de inventario'),
          request.form.get('referencia', ''),
          request.form.get('responsable', ''),
          request.form.get('observaciones', '')))
    db.execute("UPDATE productos SET stock_actual = stock_actual + ? WHERE id=?", (cantidad, prod_id))
    prod = db.execute("SELECT nombre FROM productos WHERE id=?", (prod_id,)).fetchone()
    registrar_log(db, 'Entrada producto', 'Inventario Producto', f'+{cantidad} {prod["nombre"]}')
    db.commit()
    flash(f'Entrada registrada: +{cantidad} {prod["nombre"]}.', 'success')
    db.close()
    return redirect(url_for('inventario_productos'))

@app.route('/inventario/productos/salida', methods=['POST'])
@admin_required
def salida_producto():
    db = get_db()
    prod_id = int(request.form['producto_id'])
    cantidad = int(request.form['cantidad'])
    forzar_negativo = es_admin() and request.form.get('forzar_stock_negativo') == 'on'
    prod = db.execute("SELECT nombre, stock_actual FROM productos WHERE id=?", (prod_id,)).fetchone()
    if cantidad > prod['stock_actual'] and not forzar_negativo:
        flash(f'Stock insuficiente. Solo hay {prod["stock_actual"]} unidades de {prod["nombre"]}.', 'danger')
        db.close()
        return redirect(url_for('inventario_productos'))
    db.execute("""
        INSERT INTO movimientos_producto (producto_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones)
        VALUES (?,?,?,?,?,?,?,?)
    """, (prod_id, 'Salida', cantidad,
          request.form['fecha'],
          request.form.get('motivo', 'Venta'),
          request.form.get('referencia', ''),
          request.form.get('responsable', ''),
          request.form.get('observaciones', '')))
    db.execute("UPDATE productos SET stock_actual = stock_actual - ? WHERE id=?", (cantidad, prod_id))
    registrar_log(db, 'Salida producto', 'Inventario Producto', f'-{cantidad} {prod["nombre"]}')
    db.commit()
    flash(f'Salida registrada: -{cantidad} {prod["nombre"]}.', 'success')
    db.close()
    return redirect(url_for('inventario_productos'))

# ─── Salidas de fábrica (despachos a ferias / puntos de venta) ─────────────────

MOTIVOS_DESPACHO = ('Salida de fábrica', 'Devolución a fábrica')

@app.route('/despachos', methods=['GET', 'POST'])
@operario_o_admin_required
def despachos():
    """Una sola pantalla para todo lo que sale de la fábrica (o regresa): producto
    terminado y artículos de bodega. Cada línea queda en su movimiento con destino,
    fecha y responsable, y el stock se descuenta (o se devuelve) en el acto."""
    db = get_db()
    if request.method == 'POST':
        sentido = request.form.get('sentido', 'Salida')
        if sentido not in ('Salida', 'Entrada'):
            sentido = 'Salida'
        destino = request.form.get('destino', '').strip()
        fecha = request.form.get('fecha') or date.today().isoformat()
        responsable = request.form.get('responsable', '').strip() or session.get('nombre', '')
        obs = request.form.get('observaciones', '').strip()
        forzar = es_admin() and request.form.get('forzar_stock_negativo') == 'on'
        motivo = MOTIVOS_DESPACHO[0] if sentido == 'Salida' else MOTIVOS_DESPACHO[1]
        if not destino:
            flash('Escribe el destino (feria, punto de venta o cliente).', 'warning')
            db.close()
            return redirect(url_for('despachos'))

        lineas = []
        for p in db.execute("SELECT id, nombre, stock_actual FROM productos").fetchall():
            cant = _entero(request.form.get(f'prod_{p["id"]}'))
            if cant:
                lineas.append(('productos', 'movimientos_producto', 'producto_id', p, cant))
        for a in db.execute("SELECT id, nombre, stock_actual FROM articulos_bodega WHERE activo=1").fetchall():
            cant = _entero(request.form.get(f'art_{a["id"]}'))
            if cant:
                lineas.append(('articulos_bodega', 'movimientos_bodega', 'articulo_id', a, cant))
        if not lineas:
            flash('No escribiste ninguna cantidad.', 'warning')
            db.close()
            return redirect(url_for('despachos'))

        if sentido == 'Salida' and not forzar:
            faltan = [f'{item["nombre"]}: hay {item["stock_actual"] or 0}, salen {cant}'
                      for _, _, _, item, cant in lineas if cant > (item['stock_actual'] or 0)]
            if faltan:
                flash('No alcanza el stock del sistema: ' + '; '.join(faltan) +
                      '. Si el stock del sistema está desactualizado, un administrador puede forzar la salida.', 'danger')
                db.close()
                return redirect(url_for('despachos'))

        for tabla, tabla_mov, col, item, cant in lineas:
            db.execute(f"""
                INSERT INTO {tabla_mov} ({col}, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones)
                VALUES (?,?,?,?,?,?,?,?)
            """, (item['id'], sentido, cant, fecha, motivo, destino, responsable, obs))
            db.execute(f"UPDATE {tabla} SET stock_actual = stock_actual + ? WHERE id=?",
                       (cant if sentido == 'Entrada' else -cant, item['id']))
        resumen = ', '.join(f'{cant} {item["nombre"]}' for _, _, _, item, cant in lineas)
        registrar_log(db, motivo, 'Despachos', f'{destino} — {resumen} ({responsable})')
        db.commit()
        db.close()
        flash(f'{motivo} registrada ({destino}): {resumen}.', 'success')
        return redirect(url_for('despachos'))

    productos = db.execute("SELECT id, nombre, stock_actual FROM productos ORDER BY nombre").fetchall()
    articulos = db.execute(
        "SELECT id, nombre, categoria, stock_actual FROM articulos_bodega WHERE activo=1 ORDER BY categoria, nombre"
    ).fetchall()
    marcas = ','.join('?' * len(MOTIVOS_DESPACHO))
    recientes = db.execute(f"""
        SELECT m.fecha, m.tipo, m.cantidad, m.referencia, m.responsable, p.nombre as item, m.id, 'Producto' as clase
        FROM movimientos_producto m JOIN productos p ON p.id=m.producto_id WHERE m.motivo IN ({marcas})
        UNION ALL
        SELECT m.fecha, m.tipo, m.cantidad, m.referencia, m.responsable, a.nombre as item, m.id, 'Bodega' as clase
        FROM movimientos_bodega m JOIN articulos_bodega a ON a.id=m.articulo_id WHERE m.motivo IN ({marcas})
        ORDER BY 1 DESC, 7 DESC LIMIT 60
    """, (*MOTIVOS_DESPACHO, *MOTIVOS_DESPACHO)).fetchall()
    destinos = [r['referencia'] for r in db.execute("""
        SELECT DISTINCT referencia FROM movimientos_bodega WHERE referencia IS NOT NULL AND referencia != ''
        UNION SELECT DISTINCT referencia FROM movimientos_producto WHERE referencia IS NOT NULL AND referencia != ''
    """).fetchall()]
    db.close()
    return render_template('despachos.html', productos=productos, articulos=articulos, recientes=recientes,
                           destinos=sorted(set(destinos)), hoy=date.today().isoformat(), es_admin=es_admin())

# ─── Compras MP ────────────────────────────────────────────────────────────────

@app.route('/compras/mp', methods=['GET', 'POST'])
def compras_mp():
    db = get_db()
    if request.method == 'POST':
        if not es_admin():
            flash('Solo los administradores pueden registrar compras.', 'danger')
            db.close()
            return redirect(url_for('compras_mp'))
        mp_id = request.form['materia_prima_id']
        fecha = request.form['fecha']
        cantidad = float(request.form['cantidad'])
        unidad = request.form['unidad']
        proveedor = request.form.get('proveedor', '')
        precio_u = request.form.get('precio_unitario') or None
        precio_t = request.form.get('precio_total') or None
        factura = request.form.get('numero_factura', '')
        obs = request.form.get('observaciones', '')

        mp = db.execute("SELECT nombre, unidad FROM materias_primas WHERE id=?", (mp_id,)).fetchone()
        # El stock se lleva en la unidad de la materia prima: una compra de 1 kg de algo
        # que se inventaría en g debe sumar 1000 g, no 1.
        cantidad_stock = convertir_unidad(cantidad, unidad, mp['unidad'])
        if cantidad_stock is None:
            flash(f'{mp["nombre"]} se inventaría en {mp["unidad"]}; no se puede registrar la compra en {unidad}.', 'danger')
            db.close()
            return redirect(url_for('compras_mp'))

        db.execute("""
            INSERT INTO compras_mp (materia_prima_id, fecha, cantidad, unidad, proveedor,
            precio_unitario, precio_total, numero_factura, observaciones)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (mp_id, fecha, cantidad, unidad, proveedor, precio_u, precio_t, factura, obs))

        db.execute("UPDATE materias_primas SET stock_actual = stock_actual + ? WHERE id=?",
                   (cantidad_stock, mp_id))
        registrar_log(db, 'Nueva compra', 'Compras MP', f'{mp["nombre"]} — {cantidad} {unidad} — {fecha}')
        db.commit()
        extra = f' (= {round(cantidad_stock, 4)} {mp["unidad"]} en inventario)' if unidad != mp['unidad'] else ''
        flash(f'Compra registrada y stock actualizado{extra}.', 'success')
        db.close()
        return redirect(url_for('compras_mp'))

    mps = db.execute("SELECT * FROM materias_primas WHERE activo=1 ORDER BY nombre").fetchall()
    compras = db.execute("""
        SELECT c.*, mp.nombre as mp_nombre, mp.unidad as mp_unidad
        FROM compras_mp c JOIN materias_primas mp ON mp.id=c.materia_prima_id
        ORDER BY c.fecha DESC, c.id DESC LIMIT 50
    """).fetchall()
    hoy = date.today().isoformat()
    db.close()
    return render_template('compras_mp.html', mps=mps, compras=compras, hoy=hoy)

# ─── Compras Empaques ──────────────────────────────────────────────────────────

@app.route('/compras/empaques', methods=['GET', 'POST'])
def compras_empaques():
    db = get_db()
    if request.method == 'POST':
        if not es_admin():
            flash('Solo los administradores pueden registrar compras.', 'danger')
            db.close()
            return redirect(url_for('compras_empaques'))
        emp_id = request.form['tipo_empaque_id']
        fecha = request.form['fecha']
        cantidad = int(request.form['cantidad'])
        proveedor = request.form.get('proveedor', '')
        precio_u = request.form.get('precio_unitario') or None
        precio_t = request.form.get('precio_total') or None
        factura = request.form.get('numero_factura', '')
        obs = request.form.get('observaciones', '')

        db.execute("""
            INSERT INTO compras_empaque (tipo_empaque_id, fecha, cantidad, proveedor,
            precio_unitario, precio_total, numero_factura, observaciones)
            VALUES (?,?,?,?,?,?,?,?)
        """, (emp_id, fecha, cantidad, proveedor, precio_u, precio_t, factura, obs))

        mover_empaque(db, emp_id, cantidad, 'Entrada', 'Compra', factura or proveedor, obs, fecha=fecha)
        emp_nombre = db.execute("SELECT nombre FROM tipos_empaque WHERE id=?", (emp_id,)).fetchone()['nombre']
        registrar_log(db, 'Nueva compra', 'Compras Empaques', f'{emp_nombre} — {cantidad} uds — {fecha}')
        db.commit()
        flash('Compra de empaque registrada.', 'success')
        db.close()
        return redirect(url_for('compras_empaques'))

    empaques = db.execute("""
        SELECT te.*, p.nombre as producto_nombre
        FROM tipos_empaque te LEFT JOIN productos p ON p.id=te.producto_id
        ORDER BY p.nombre, te.nombre
    """).fetchall()
    compras = db.execute("""
        SELECT c.*, te.nombre as emp_nombre
        FROM compras_empaque c JOIN tipos_empaque te ON te.id=c.tipo_empaque_id
        ORDER BY c.fecha DESC, c.id DESC LIMIT 50
    """).fetchall()
    hoy = date.today().isoformat()
    db.close()
    return render_template('compras_empaques.html', empaques=empaques, compras=compras, hoy=hoy)

# ─── Operarios ────────────────────────────────────────────────────────────────

@app.route('/operarios', methods=['GET', 'POST'])
def operarios():
    db = get_db()
    if request.method == 'POST':
        if not es_admin():
            flash('Solo los administradores pueden modificar operarios.', 'danger')
            db.close()
            return redirect(url_for('operarios'))
        accion = request.form.get('accion')
        if accion == 'nuevo':
            nombre_op = request.form['nombre']
            db.execute("INSERT INTO operarios (nombre, cedula, cargo) VALUES (?,?,?)",
                       (nombre_op, request.form.get('cedula', ''), request.form.get('cargo', 'Operario')))
            registrar_log(db, 'Nuevo operario', 'Operarios', nombre_op)
            flash('Operario agregado.', 'success')
        elif accion == 'toggle':
            op_id = request.form['operario_id']
            op = db.execute("SELECT nombre, activo FROM operarios WHERE id=?", (op_id,)).fetchone()
            db.execute("UPDATE operarios SET activo = 1 - activo WHERE id=?", (op_id,))
            estado = 'desactivado' if op['activo'] else 'activado'
            registrar_log(db, f'Operario {estado}', 'Operarios', op['nombre'])
            flash('Estado del operario actualizado.', 'info')
        db.commit()
        db.close()
        return redirect(url_for('operarios'))

    ops = db.execute("SELECT * FROM operarios ORDER BY activo DESC, nombre").fetchall()
    db.close()
    return render_template('operarios.html', operarios=ops)

# ─── Reportes ─────────────────────────────────────────────────────────────────

@app.route('/reportes')
def reportes():
    db = get_db()
    mes = request.args.get('mes', datetime.now().strftime('%Y-%m'))

    produccion_mes = db.execute("""
        SELECT p.nombre as producto, COUNT(*) as lotes,
               SUM(lp.num_lotes) as total_lotes_prod,
               SUM(lp.litros_producidos) as total_litros
        FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
        WHERE substr(lp.fecha_produccion, 1, 7)=?
        GROUP BY lp.producto_id, p.nombre
    """, (mes,)).fetchall()

    envasado_mes = db.execute("""
        SELECT p.nombre as producto,
               COUNT(*) as sesiones,
               SUM(es.unidades_envasadas) as total_envasadas,
               SUM(es.unidades_etiquetadas) as total_etiquetadas,
               SUM(es.unidades_almacenadas) as total_almacenadas
        FROM envasado_sesiones es JOIN productos p ON p.id=es.producto_id
        WHERE substr(es.fecha, 1, 7)=?
        GROUP BY es.producto_id, p.nombre
    """, (mes,)).fetchall()

    sesiones_con_merma = db.execute("""
        SELECT es.id, es.codigo_sesion, p.nombre as producto, es.unidades_envasadas,
               es.unidades_etiquetadas, es.unidades_almacenadas
        FROM envasado_sesiones es JOIN productos p ON p.id=es.producto_id
        WHERE substr(es.fecha, 1, 7)=?
          AND ((es.unidades_etiquetadas IS NOT NULL AND es.unidades_etiquetadas != es.unidades_envasadas)
            OR (es.unidades_almacenadas IS NOT NULL AND es.unidades_almacenadas != es.unidades_etiquetadas))
        ORDER BY es.id DESC
    """, (mes,)).fetchall()

    consumo_mp_mes = db.execute("""
        SELECT mp.nombre, SUM(lc.cantidad_usada) as total, lc.unidad
        FROM lote_consumo_mp lc
        JOIN materias_primas mp ON mp.id=lc.materia_prima_id
        JOIN lotes_produccion lp ON lp.id=lc.lote_id
        WHERE substr(lp.fecha_produccion, 1, 7)=?
        GROUP BY lc.materia_prima_id, lc.unidad, mp.nombre
        ORDER BY total DESC
    """, (mes,)).fetchall()

    compras_mp_mes = db.execute("""
        SELECT mp.nombre, SUM(c.cantidad) as total, c.unidad,
               SUM(c.precio_total) as costo
        FROM compras_mp c JOIN materias_primas mp ON mp.id=c.materia_prima_id
        WHERE substr(c.fecha, 1, 7)=?
        GROUP BY c.materia_prima_id, mp.nombre, c.unidad
    """, (mes,)).fetchall()

    db.close()
    return render_template('reportes.html', mes=mes,
        produccion_mes=produccion_mes,
        envasado_mes=envasado_mes,
        sesiones_con_merma=sesiones_con_merma,
        consumo_mp_mes=consumo_mp_mes,
        compras_mp_mes=compras_mp_mes)

# ─── Productos ────────────────────────────────────────────────────────────────

@app.route('/productos')
def productos_lista():
    db = get_db()
    productos = db.execute("SELECT * FROM productos ORDER BY id").fetchall()
    producto_formulas = {}
    for p in productos:
        ingredientes = db.execute("""
            SELECT fi.id, mp.nombre, fi.cantidad, fi.unidad
            FROM formula_ingredientes fi
            JOIN materias_primas mp ON mp.id = fi.materia_prima_id
            WHERE fi.producto_id = ?
        """, (p['id'],)).fetchall()
        producto_formulas[p['id']] = ingredientes
    litros_formula = {p['id']: litros_de_formula(p['id'], db) for p in productos}
    descuadradas = {p['id'] for p in productos if formula_descuadrada(p, litros_formula[p['id']])}
    mps = db.execute("SELECT * FROM materias_primas WHERE activo=1 ORDER BY nombre").fetchall()
    formula_grupos = db.execute("SELECT * FROM formula_grupos ORDER BY nombre").fetchall()
    db.close()
    return render_template('productos.html', productos=productos,
                           producto_formulas=producto_formulas, mps=mps, formula_grupos=formula_grupos,
                           litros_formula=litros_formula, descuadradas=descuadradas)

@app.route('/productos/grupos/nuevo', methods=['POST'])
@admin_required
def formula_grupo_nuevo():
    db = get_db()
    nombre = request.form['nombre'].strip()
    descripcion = request.form.get('descripcion', '').strip()
    existe = db.execute("SELECT id FROM formula_grupos WHERE nombre=?", (nombre,)).fetchone()
    if existe:
        flash(f'El grupo "{nombre}" ya existe.', 'warning')
    else:
        db.execute("INSERT INTO formula_grupos (nombre, descripcion) VALUES (?,?)", (nombre, descripcion))
        registrar_log(db, 'Nuevo grupo de fórmula', 'Productos', nombre)
        db.commit()
        flash(f'Grupo "{nombre}" creado. Ahora asígnalo a los productos que comparten esa mezcla.', 'success')
    db.close()
    return redirect(url_for('productos_lista'))

@app.route('/productos/<int:prod_id>/grupo', methods=['POST'])
@admin_required
def producto_asignar_grupo(prod_id):
    db = get_db()
    grupo_id = request.form.get('formula_grupo_id') or None
    db.execute("UPDATE productos SET formula_grupo_id=? WHERE id=?", (grupo_id, prod_id))
    registrar_log(db, 'Asignar grupo de fórmula', 'Productos', f'Producto #{prod_id} → grupo {grupo_id or "ninguno"}')
    db.commit()
    flash('Grupo de fórmula del producto actualizado.', 'success')
    db.close()
    return redirect(url_for('productos_lista'))

@app.route('/productos/nuevo', methods=['POST'])
@admin_required
def producto_nuevo():
    db = get_db()
    nombre = request.form['nombre'].strip()
    tamano_envase = int(request.form['tamano_envase_ml'])
    litros_lote = float(request.form['litros_por_lote'])
    uds_raw = request.form.get('unidades_por_lote', '').strip()
    unidades_lote = int(uds_raw) if uds_raw else int((litros_lote * 1000) / tamano_envase)
    descripcion = request.form.get('descripcion', '')
    prefijo = request.form.get('prefijo_lote', '').strip().upper()
    formula_grupo_id = request.form.get('formula_grupo_id') or None

    db.execute("""
        INSERT INTO productos (nombre, tamano_envase_ml, litros_por_lote, unidades_por_lote, descripcion,
                                prefijo_lote, formula_grupo_id)
        VALUES (?,?,?,?,?,?,?)
    """, (nombre, tamano_envase, litros_lote, unidades_lote, descripcion, prefijo or None, formula_grupo_id))
    prod_id = db.last_id()

    # Insertar ingredientes de la fórmula
    mp_ids = request.form.getlist('mp_id')
    cantidades = request.form.getlist('mp_cantidad')
    unidades = request.form.getlist('mp_unidad')

    for mp_id, cantidad, unidad in zip(mp_ids, cantidades, unidades):
        if mp_id and cantidad:
            db.execute("""
                INSERT INTO formula_ingredientes (producto_id, materia_prima_id, cantidad, unidad)
                VALUES (?,?,?,?)
            """, (prod_id, int(mp_id), float(cantidad), unidad))

    db.commit()
    flash(f'Producto "{nombre}" agregado con su fórmula.', 'success')
    db.close()
    return redirect(url_for('productos_lista'))

@app.route('/productos/<int:prod_id>/ingrediente/agregar', methods=['POST'])
@admin_required
def agregar_ingrediente(prod_id):
    db = get_db()
    mp_id = request.form['mp_id']
    cantidad = float(request.form['cantidad'])
    unidad = request.form['unidad']
    # Verificar si ya existe ese ingrediente en la fórmula
    existe = db.execute(
        "SELECT id FROM formula_ingredientes WHERE producto_id=? AND materia_prima_id=?",
        (prod_id, mp_id)
    ).fetchone()
    if existe:
        db.execute("UPDATE formula_ingredientes SET cantidad=?, unidad=? WHERE id=?",
                   (cantidad, unidad, existe['id']))
        flash('Ingrediente actualizado en la fórmula.', 'info')
    else:
        db.execute("""
            INSERT INTO formula_ingredientes (producto_id, materia_prima_id, cantidad, unidad)
            VALUES (?,?,?,?)
        """, (prod_id, mp_id, cantidad, unidad))
        flash('Ingrediente agregado a la fórmula.', 'success')
    db.commit()
    db.close()
    return redirect(url_for('productos_lista'))

@app.route('/productos/<int:prod_id>/ingrediente/<int:ing_id>/eliminar', methods=['POST'])
@admin_required
def eliminar_ingrediente(prod_id, ing_id):
    db = get_db()
    db.execute("DELETE FROM formula_ingredientes WHERE id=? AND producto_id=?", (ing_id, prod_id))
    db.commit()
    flash('Ingrediente eliminado.', 'info')
    db.close()
    return redirect(url_for('productos_lista'))

@app.route('/productos/<int:prod_id>/editar', methods=['POST'])
@admin_required
def editar_producto(prod_id):
    db = get_db()
    db.execute("""
        UPDATE productos SET nombre=?, tamano_envase_ml=?, litros_por_lote=?,
        unidades_por_lote=?, descripcion=?, prefijo_lote=? WHERE id=?
    """, (
        request.form['nombre'],
        int(request.form['tamano_envase_ml']),
        float(request.form['litros_por_lote']),
        int(request.form['unidades_por_lote']),
        request.form.get('descripcion', ''),
        request.form.get('prefijo_lote', '').upper() or None,
        prod_id
    ))
    db.commit()
    flash('Producto actualizado.', 'success')
    prod = db.execute("SELECT * FROM productos WHERE id=?", (prod_id,)).fetchone()
    litros_formula = litros_de_formula(prod_id, db)
    if formula_descuadrada(prod, litros_formula):
        flash(f'Ojo: la fórmula de {prod["nombre"]} suma unos {litros_formula} L, pero "Litros por lote" '
              f'dice {prod["litros_por_lote"]} L. Al producir se descontaría de más: pon en "Litros por lote" '
              f'los litros que rinde la fórmula.', 'warning')
    db.close()
    return redirect(url_for('productos_lista'))

# ─── Bodega ───────────────────────────────────────────────────────────────────

CATEGORIAS_BODEGA = ['Bolsas', 'Cepillos', 'Kits', 'Accesorios', 'General']

@app.route('/bodega')
def bodega():
    db = get_db()
    cat = request.args.get('categoria', '')
    q = "SELECT * FROM articulos_bodega WHERE activo=1"
    params = []
    if cat:
        q += " AND categoria=?"; params.append(cat)
    q += " ORDER BY categoria, nombre"
    articulos = db.execute(q, params).fetchall()

    alertas = db.execute(
        "SELECT COUNT(*) as n FROM articulos_bodega WHERE stock_actual <= stock_minimo AND activo=1"
    ).fetchone()['n']

    movimientos = db.execute("""
        SELECT m.*, a.nombre as articulo_nombre
        FROM movimientos_bodega m
        JOIN articulos_bodega a ON a.id = m.articulo_id
        ORDER BY m.id DESC LIMIT 30
    """).fetchall()

    categorias = db.execute(
        "SELECT DISTINCT categoria FROM articulos_bodega WHERE activo=1 ORDER BY categoria"
    ).fetchall()

    hoy = date.today().isoformat()
    db.close()
    return render_template('bodega.html', articulos=articulos, movimientos=movimientos,
                           alertas=alertas, categorias=categorias,
                           categorias_lista=CATEGORIAS_BODEGA,
                           cat_filtro=cat, hoy=hoy)

@app.route('/bodega/articulo/nuevo', methods=['POST'])
@admin_required
def bodega_articulo_nuevo():
    db = get_db()
    db.execute("""
        INSERT INTO articulos_bodega (nombre, categoria, unidad, stock_actual, stock_minimo, descripcion)
        VALUES (?,?,?,?,?,?)
    """, (
        request.form['nombre'],
        request.form.get('categoria', 'General'),
        request.form.get('unidad', 'und'),
        int(request.form.get('stock_actual', 0)),
        int(request.form.get('stock_minimo', 10)),
        request.form.get('descripcion', '')
    ))
    db.commit()
    flash(f'Artículo "{request.form["nombre"]}" agregado a bodega.', 'success')
    db.close()
    return redirect(url_for('bodega'))

@app.route('/bodega/entrada', methods=['POST'])
@admin_required
def bodega_entrada():
    db = get_db()
    art_id  = int(request.form['articulo_id'])
    cantidad = int(request.form['cantidad'])
    db.execute("""
        INSERT INTO movimientos_bodega
        (articulo_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones)
        VALUES (?,?,?,?,?,?,?,?)
    """, (art_id, 'Entrada', cantidad,
          request.form['fecha'],
          request.form.get('motivo', 'Compra'),
          request.form.get('referencia', ''),
          request.form.get('responsable', ''),
          request.form.get('observaciones', '')))
    db.execute("UPDATE articulos_bodega SET stock_actual = stock_actual + ? WHERE id=?", (cantidad, art_id))
    art = db.execute("SELECT nombre FROM articulos_bodega WHERE id=?", (art_id,)).fetchone()
    registrar_log(db, 'Entrada bodega', 'Bodega', f'+{cantidad} {art["nombre"]}')
    db.commit()
    flash(f'Entrada registrada: +{cantidad} {art["nombre"]}.', 'success')
    db.close()
    return redirect(url_for('bodega'))

@app.route('/bodega/salida', methods=['POST'])
@admin_required
def bodega_salida():
    db = get_db()
    art_id  = int(request.form['articulo_id'])
    cantidad = int(request.form['cantidad'])
    art = db.execute("SELECT nombre, stock_actual FROM articulos_bodega WHERE id=?", (art_id,)).fetchone()
    if cantidad > art['stock_actual']:
        flash(f'Stock insuficiente. Solo hay {art["stock_actual"]} unidades de {art["nombre"]}.', 'danger')
        db.close()
        return redirect(url_for('bodega'))
    db.execute("""
        INSERT INTO movimientos_bodega
        (articulo_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones)
        VALUES (?,?,?,?,?,?,?,?)
    """, (art_id, 'Salida', cantidad,
          request.form['fecha'],
          request.form.get('motivo', 'Uso'),
          request.form.get('referencia', ''),
          request.form.get('responsable', ''),
          request.form.get('observaciones', '')))
    db.execute("UPDATE articulos_bodega SET stock_actual = stock_actual - ? WHERE id=?", (cantidad, art_id))
    registrar_log(db, 'Salida bodega', 'Bodega', f'-{cantidad} {art["nombre"]}')
    db.commit()
    flash(f'Salida registrada: -{cantidad} {art["nombre"]}.', 'success')
    db.close()
    return redirect(url_for('bodega'))

@app.route('/bodega/ajuste', methods=['POST'])
@admin_required
def bodega_ajuste():
    db = get_db()
    art_id = int(request.form['articulo_id'])
    nuevo  = int(request.form['nuevo_stock'])
    art_n = db.execute("SELECT nombre FROM articulos_bodega WHERE id=?", (art_id,)).fetchone()['nombre']
    db.execute("UPDATE articulos_bodega SET stock_actual=? WHERE id=?", (nuevo, art_id))
    registrar_log(db, 'Ajuste bodega', 'Bodega', f'{art_n} → {nuevo}')
    db.commit()
    flash('Stock ajustado correctamente.', 'info')
    db.close()
    return redirect(url_for('bodega'))

# ─── Compras Bodega ───────────────────────────────────────────────────────────

@app.route('/compras/bodega', methods=['GET', 'POST'])
def compras_bodega():
    db = get_db()
    if request.method == 'POST':
        if not es_admin():
            flash('Solo los administradores pueden registrar compras.', 'danger')
            db.close()
            return redirect(url_for('compras_bodega'))
        art_id   = int(request.form['articulo_id'])
        fecha    = request.form['fecha']
        cantidad = int(request.form['cantidad'])
        proveedor = request.form.get('proveedor', '')
        precio_u  = request.form.get('precio_unitario') or None
        precio_t  = request.form.get('precio_total') or None
        factura   = request.form.get('numero_factura', '')
        obs       = request.form.get('observaciones', '')

        db.execute("""
            INSERT INTO compras_bodega
            (articulo_id, fecha, cantidad, proveedor, precio_unitario, precio_total, numero_factura, observaciones)
            VALUES (?,?,?,?,?,?,?,?)
        """, (art_id, fecha, cantidad, proveedor, precio_u, precio_t, factura, obs))

        db.execute("""
            INSERT INTO movimientos_bodega
            (articulo_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones)
            VALUES (?,?,?,?,?,?,?,?)
        """, (art_id, 'Entrada', cantidad, fecha, 'Compra', factura, proveedor, obs))

        db.execute("UPDATE articulos_bodega SET stock_actual = stock_actual + ? WHERE id=?",
                   (cantidad, art_id))
        db.commit()
        art = db.execute("SELECT nombre FROM articulos_bodega WHERE id=?", (art_id,)).fetchone()
        registrar_log(db, 'Nueva compra', 'Compras Bodega', f'{art["nombre"]} — {cantidad} uds — {fecha}')
        db.commit()
        flash(f'Compra registrada: +{cantidad} {art["nombre"]}.', 'success')
        db.close()
        return redirect(url_for('compras_bodega'))

    articulos = db.execute(
        "SELECT * FROM articulos_bodega WHERE activo=1 ORDER BY categoria, nombre"
    ).fetchall()
    compras = db.execute("""
        SELECT cb.*, ab.nombre as art_nombre, ab.unidad as art_unidad
        FROM compras_bodega cb
        JOIN articulos_bodega ab ON ab.id = cb.articulo_id
        ORDER BY cb.fecha DESC, cb.id DESC LIMIT 50
    """).fetchall()
    hoy = date.today().isoformat()
    db.close()
    return render_template('compras_bodega.html', articulos=articulos, compras=compras, hoy=hoy)

# ─── Editar / Eliminar Compras ────────────────────────────────────────────────

@app.route('/compras/mp/<int:cid>/eliminar', methods=['POST'])
@admin_required
def eliminar_compra_mp(cid):
    db = get_db()
    c = db.execute("SELECT * FROM compras_mp WHERE id=?", (cid,)).fetchone()
    if c:
        unidad_stock = db.execute("SELECT unidad FROM materias_primas WHERE id=?", (c['materia_prima_id'],)).fetchone()['unidad']
        revertir = convertir_unidad(c['cantidad'], c['unidad'], unidad_stock)
        db.execute("UPDATE materias_primas SET stock_actual = stock_actual - ? WHERE id=?",
                   (c['cantidad'] if revertir is None else revertir, c['materia_prima_id']))
        mp_n = db.execute("SELECT nombre FROM materias_primas WHERE id=?", (c['materia_prima_id'],)).fetchone()['nombre']
        db.execute("DELETE FROM compras_mp WHERE id=?", (cid,))
        registrar_log(db, 'Eliminar compra', 'Compras MP', f'{mp_n} — {c["cantidad"]} {c["unidad"]} — {c["fecha"]}')
        db.commit()
        flash(f'Compra eliminada. Stock revertido en {c["cantidad"]} {c["unidad"]}.', 'info')
    db.close()
    return redirect(url_for('compras_mp'))

@app.route('/compras/mp/<int:cid>/editar', methods=['POST'])
@admin_required
def editar_compra_mp(cid):
    db = get_db()
    c = db.execute("SELECT * FROM compras_mp WHERE id=?", (cid,)).fetchone()
    if c:
        nueva_cant = float(request.form['cantidad'])
        diferencia  = nueva_cant - float(c['cantidad'])
        db.execute("""
            UPDATE compras_mp SET fecha=?, cantidad=?, proveedor=?,
            precio_unitario=?, precio_total=?, numero_factura=?, observaciones=?
            WHERE id=?
        """, (
            request.form['fecha'], nueva_cant,
            request.form.get('proveedor', ''),
            request.form.get('precio_unitario') or None,
            request.form.get('precio_total') or None,
            request.form.get('numero_factura', ''),
            request.form.get('observaciones', ''),
            cid
        ))
        if diferencia != 0:
            unidad_stock = db.execute("SELECT unidad FROM materias_primas WHERE id=?", (c['materia_prima_id'],)).fetchone()['unidad']
            dif_stock = convertir_unidad(diferencia, c['unidad'], unidad_stock)
            db.execute("UPDATE materias_primas SET stock_actual = stock_actual + ? WHERE id=?",
                       (diferencia if dif_stock is None else dif_stock, c['materia_prima_id']))
        mp_n = db.execute("SELECT nombre FROM materias_primas WHERE id=?", (c['materia_prima_id'],)).fetchone()['nombre']
        registrar_log(db, 'Editar compra', 'Compras MP', f'{mp_n} — cantidad: {c["cantidad"]}→{nueva_cant}')
        db.commit()
        flash('Compra de MP actualizada. Stock ajustado.', 'success')
    db.close()
    return redirect(url_for('compras_mp'))

@app.route('/compras/empaques/<int:cid>/eliminar', methods=['POST'])
@admin_required
def eliminar_compra_empaque(cid):
    db = get_db()
    c = db.execute("SELECT * FROM compras_empaque WHERE id=?", (cid,)).fetchone()
    if c:
        mover_empaque(db, c['tipo_empaque_id'], -c['cantidad'], 'Anulación', 'Compra eliminada',
                      c['numero_factura'] or c['proveedor'] or '')
        emp_n = db.execute("SELECT nombre FROM tipos_empaque WHERE id=?", (c['tipo_empaque_id'],)).fetchone()['nombre']
        db.execute("DELETE FROM compras_empaque WHERE id=?", (cid,))
        registrar_log(db, 'Eliminar compra', 'Compras Empaques', f'{emp_n} — {c["cantidad"]} uds — {c["fecha"]}')
        db.commit()
        flash(f'Compra eliminada. Stock de empaque revertido en {c["cantidad"]} uds.', 'info')
    db.close()
    return redirect(url_for('compras_empaques'))

@app.route('/compras/empaques/<int:cid>/editar', methods=['POST'])
@admin_required
def editar_compra_empaque(cid):
    db = get_db()
    c = db.execute("SELECT * FROM compras_empaque WHERE id=?", (cid,)).fetchone()
    if c:
        nueva_cant = int(request.form['cantidad'])
        diferencia  = nueva_cant - int(c['cantidad'])
        db.execute("""
            UPDATE compras_empaque SET fecha=?, cantidad=?, proveedor=?,
            precio_unitario=?, precio_total=?, numero_factura=?, observaciones=?
            WHERE id=?
        """, (
            request.form['fecha'], nueva_cant,
            request.form.get('proveedor', ''),
            request.form.get('precio_unitario') or None,
            request.form.get('precio_total') or None,
            request.form.get('numero_factura', ''),
            request.form.get('observaciones', ''),
            cid
        ))
        mover_empaque(db, c['tipo_empaque_id'], diferencia, 'Ajuste', 'Compra editada',
                      request.form.get('numero_factura', '') or c['numero_factura'] or '')
        emp_n = db.execute("SELECT nombre FROM tipos_empaque WHERE id=?", (c['tipo_empaque_id'],)).fetchone()['nombre']
        registrar_log(db, 'Editar compra', 'Compras Empaques', f'{emp_n} — cantidad: {c["cantidad"]}→{nueva_cant}')
        db.commit()
        flash('Compra de empaque actualizada. Stock ajustado.', 'success')
    db.close()
    return redirect(url_for('compras_empaques'))

@app.route('/compras/bodega/<int:cid>/eliminar', methods=['POST'])
@admin_required
def eliminar_compra_bodega(cid):
    db = get_db()
    c = db.execute("SELECT * FROM compras_bodega WHERE id=?", (cid,)).fetchone()
    if c:
        db.execute("UPDATE articulos_bodega SET stock_actual = stock_actual - ? WHERE id=?",
                   (c['cantidad'], c['articulo_id']))
        db.execute("""
            INSERT INTO movimientos_bodega (articulo_id, tipo, cantidad, fecha, motivo, responsable)
            VALUES (?,?,?,?,?,?)
        """, (c['articulo_id'], 'Anulación', c['cantidad'],
              date.today().isoformat(), 'Anulación de compra', session.get('nombre', '')))
        art_n = db.execute("SELECT nombre FROM articulos_bodega WHERE id=?", (c['articulo_id'],)).fetchone()['nombre']
        db.execute("DELETE FROM compras_bodega WHERE id=?", (cid,))
        registrar_log(db, 'Eliminar compra', 'Compras Bodega', f'{art_n} — {c["cantidad"]} uds — {c["fecha"]}')
        db.commit()
        flash(f'Compra eliminada. Stock revertido en {c["cantidad"]} uds.', 'info')
    db.close()
    return redirect(url_for('compras_bodega'))

@app.route('/compras/bodega/<int:cid>/editar', methods=['POST'])
@admin_required
def editar_compra_bodega(cid):
    db = get_db()
    c = db.execute("SELECT * FROM compras_bodega WHERE id=?", (cid,)).fetchone()
    if c:
        nueva_cant = int(request.form['cantidad'])
        diferencia  = nueva_cant - int(c['cantidad'])
        db.execute("""
            UPDATE compras_bodega SET fecha=?, cantidad=?, proveedor=?,
            precio_unitario=?, precio_total=?, numero_factura=?, observaciones=?
            WHERE id=?
        """, (
            request.form['fecha'], nueva_cant,
            request.form.get('proveedor', ''),
            request.form.get('precio_unitario') or None,
            request.form.get('precio_total') or None,
            request.form.get('numero_factura', ''),
            request.form.get('observaciones', ''),
            cid
        ))
        if diferencia != 0:
            db.execute("UPDATE articulos_bodega SET stock_actual = stock_actual + ? WHERE id=?",
                       (diferencia, c['articulo_id']))
        art_n = db.execute("SELECT nombre FROM articulos_bodega WHERE id=?", (c['articulo_id'],)).fetchone()['nombre']
        registrar_log(db, 'Editar compra', 'Compras Bodega', f'{art_n} — cantidad: {c["cantidad"]}→{nueva_cant}')
        db.commit()
        flash('Compra de bodega actualizada. Stock ajustado.', 'success')
    db.close()
    return redirect(url_for('compras_bodega'))

# ─── Eventos / Ferias ───────────────────────────────────────────────────────────

TIPOS_EVENTO = ['Feria', 'Evento', 'Tienda', 'Envío Directo']

def calcular_checklist_evento(evento_id, db):
    """Para cada elemento del checklist de montaje, cuánto ha salido, cuánto ha
    regresado y cuánto queda pendiente en ESTE evento — leyendo directamente de
    movimientos_producto (items tipo Producto) o movimientos_bodega (Demo/Equipo/
    Consumible), sin llevar un contador aparte."""
    items = db.execute("SELECT * FROM checklist_items WHERE activo=1 ORDER BY orden").fetchall()
    resultado = []
    for item in items:
        if item['tipo'] == 'Producto':
            tabla, columna_id, ref_id = 'movimientos_producto', 'producto_id', item['producto_id']
        else:
            tabla, columna_id, ref_id = 'movimientos_bodega', 'articulo_id', item['articulo_bodega_id']
        salida = db.execute(
            f"SELECT COALESCE(SUM(cantidad),0) as t FROM {tabla} WHERE evento_id=? AND {columna_id}=? AND tipo='Salida'",
            (evento_id, ref_id)
        ).fetchone()['t']
        entrada = db.execute(
            f"SELECT COALESCE(SUM(cantidad),0) as t FROM {tabla} WHERE evento_id=? AND {columna_id}=? AND tipo='Entrada'",
            (evento_id, ref_id)
        ).fetchone()['t']
        resultado.append({
            'id': item['id'], 'nombre': item['nombre'], 'tipo': item['tipo'],
            'salida': salida, 'entrada': entrada, 'pendiente': salida - entrada,
        })
    return resultado

@app.route('/eventos')
def eventos_lista():
    db = get_db()
    filtro_tipo = request.args.get('tipo', '')
    filtro_estado = request.args.get('estado', '')
    q = "SELECT * FROM eventos WHERE 1=1"
    params = []
    if filtro_tipo:
        q += " AND tipo=?"; params.append(filtro_tipo)
    if filtro_estado:
        q += " AND estado=?"; params.append(filtro_estado)
    q += " ORDER BY id DESC"
    eventos = db.execute(q, params).fetchall()
    db.close()
    return render_template('eventos_lista.html', eventos=eventos, tipos=TIPOS_EVENTO,
                           filtro_tipo=filtro_tipo, filtro_estado=filtro_estado)

@app.route('/eventos/nuevo', methods=['GET', 'POST'])
@admin_required
def evento_nuevo():
    db = get_db()
    if request.method == 'POST':
        nombre = request.form['nombre']
        tipo = request.form['tipo']
        db.execute("""
            INSERT INTO eventos (nombre, tipo, lugar_o_cliente, fecha_inicio, fecha_fin,
                                  responsable, observaciones, estado)
            VALUES (?,?,?,?,?,?,?,?)
        """, (
            nombre, tipo,
            request.form.get('lugar_o_cliente', ''),
            request.form['fecha_inicio'], request.form.get('fecha_fin') or None,
            request.form.get('responsable', ''), request.form.get('observaciones', ''),
            'En Curso'
        ))
        evento_id = db.last_id()
        registrar_log(db, 'Nuevo evento', 'Eventos', f'{nombre} ({tipo})')
        db.commit()
        flash(f'Evento "{nombre}" creado. Registra el checklist de salida cuando montes.', 'success')
        db.close()
        return redirect(url_for('evento_detalle', evento_id=evento_id))

    hoy = date.today().isoformat()
    db.close()
    return render_template('eventos_nuevo.html', tipos=TIPOS_EVENTO, hoy=hoy)

@app.route('/eventos/<int:evento_id>')
def evento_detalle(evento_id):
    db = get_db()
    evento = db.execute("SELECT * FROM eventos WHERE id=?", (evento_id,)).fetchone()
    if not evento:
        flash('Evento no encontrado.', 'danger')
        db.close()
        return redirect(url_for('eventos_lista'))

    checklist = calcular_checklist_evento(evento_id, db)

    mov_prod = db.execute("""
        SELECT mp.*, p.nombre as item_nombre FROM movimientos_producto mp
        JOIN productos p ON p.id = mp.producto_id WHERE mp.evento_id=?
    """, (evento_id,)).fetchall()
    mov_bod = db.execute("""
        SELECT mb.*, a.nombre as item_nombre FROM movimientos_bodega mb
        JOIN articulos_bodega a ON a.id = mb.articulo_id WHERE mb.evento_id=?
    """, (evento_id,)).fetchall()
    historial = sorted(list(mov_prod) + list(mov_bod), key=lambda m: m['id'], reverse=True)

    hoy = date.today().isoformat()
    db.close()
    return render_template('eventos_detalle.html', evento=evento, checklist=checklist,
                           historial=historial, hoy=hoy, es_admin=es_admin())

@app.route('/eventos/<int:evento_id>/movimiento', methods=['POST'])
@admin_required
def evento_movimiento(evento_id):
    db = get_db()
    evento = db.execute("SELECT * FROM eventos WHERE id=?", (evento_id,)).fetchone()
    if not evento:
        flash('Evento no encontrado.', 'danger')
        db.close()
        return redirect(url_for('eventos_lista'))

    item_id = int(request.form['checklist_item_id'])
    tipo_mov = request.form['tipo_movimiento']
    cantidad = int(request.form['cantidad'])
    fecha = request.form.get('fecha') or date.today().isoformat()
    responsable = request.form.get('responsable', '')
    observaciones = request.form.get('observaciones', '')
    forzar_negativo = es_admin() and request.form.get('forzar_stock_negativo') == 'on'

    item = db.execute("SELECT * FROM checklist_items WHERE id=?", (item_id,)).fetchone()
    if not item or tipo_mov not in ('Salida', 'Entrada'):
        flash('Elemento o tipo de movimiento inválido.', 'danger')
        db.close()
        return redirect(url_for('evento_detalle', evento_id=evento_id))

    if item['tipo'] == 'Producto':
        entidad = db.execute("SELECT * FROM productos WHERE id=?", (item['producto_id'],)).fetchone()
        if tipo_mov == 'Salida' and cantidad > entidad['stock_actual'] and not forzar_negativo:
            flash(f'Stock insuficiente de {entidad["nombre"]}: hay {entidad["stock_actual"]} disponibles.', 'danger')
            db.close()
            return redirect(url_for('evento_detalle', evento_id=evento_id))
        db.execute("""
            INSERT INTO movimientos_producto
            (producto_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones, evento_id)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (item['producto_id'], tipo_mov, cantidad, fecha, evento['tipo'], evento['nombre'],
              responsable, observaciones, evento_id))
        delta = cantidad if tipo_mov == 'Entrada' else -cantidad
        db.execute("UPDATE productos SET stock_actual = stock_actual + ? WHERE id=?",
                   (delta, item['producto_id']))
    else:
        entidad = db.execute("SELECT * FROM articulos_bodega WHERE id=?", (item['articulo_bodega_id'],)).fetchone()
        if tipo_mov == 'Salida' and cantidad > entidad['stock_actual'] and not forzar_negativo:
            flash(f'Stock insuficiente de {entidad["nombre"]}: hay {entidad["stock_actual"]} disponibles.', 'danger')
            db.close()
            return redirect(url_for('evento_detalle', evento_id=evento_id))
        db.execute("""
            INSERT INTO movimientos_bodega
            (articulo_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones, evento_id)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (item['articulo_bodega_id'], tipo_mov, cantidad, fecha, evento['tipo'], evento['nombre'],
              responsable, observaciones, evento_id))
        delta = cantidad if tipo_mov == 'Entrada' else -cantidad
        db.execute("UPDATE articulos_bodega SET stock_actual = stock_actual + ? WHERE id=?",
                   (delta, item['articulo_bodega_id']))

    registrar_log(db, f'{tipo_mov} evento', 'Eventos',
                  f'{evento["nombre"]} — {tipo_mov} {cantidad} {entidad["nombre"]}')
    db.commit()
    flash(f'{tipo_mov} registrada: {cantidad} {entidad["nombre"]}.', 'success')
    db.close()
    return redirect(url_for('evento_detalle', evento_id=evento_id))

@app.route('/eventos/<int:evento_id>/cerrar', methods=['POST'])
@admin_required
def evento_cerrar(evento_id):
    db = get_db()
    evento = db.execute("SELECT nombre FROM eventos WHERE id=?", (evento_id,)).fetchone()
    if not evento:
        flash('Evento no encontrado.', 'danger')
        db.close()
        return redirect(url_for('eventos_lista'))
    db.execute("UPDATE eventos SET estado='Cerrado' WHERE id=?", (evento_id,))
    registrar_log(db, 'Cerrar evento', 'Eventos', evento['nombre'])
    db.commit()
    flash('Evento cerrado.', 'success')
    db.close()
    return redirect(url_for('evento_detalle', evento_id=evento_id))

# ─── Registro de Actividad ────────────────────────────────────────────────────

@app.route('/admin/actividad')
def admin_actividad():
    db = get_db()
    modulo = request.args.get('modulo', '')
    usuario = request.args.get('usuario', '')
    q = "SELECT * FROM log_actividad WHERE 1=1"
    params = []
    if modulo:
        q += " AND modulo=?"; params.append(modulo)
    if usuario:
        q += " AND usuario=?"; params.append(usuario)
    q += " ORDER BY id DESC LIMIT 200"
    logs = db.execute(q, params).fetchall()
    modulos = db.execute("SELECT DISTINCT modulo FROM log_actividad ORDER BY modulo").fetchall()
    usuarios = db.execute("SELECT DISTINCT usuario FROM log_actividad ORDER BY usuario").fetchall()
    db.close()
    return render_template('admin_actividad.html', logs=logs,
                           modulos=modulos, usuarios=usuarios,
                           filtro_modulo=modulo, filtro_usuario=usuario)

# ─── Admin / Respaldo ─────────────────────────────────────────────────────────

@app.route('/admin/restaurar-backup', methods=['POST'])
@admin_required
def admin_restaurar_backup():
    # Desactivado: borraba todas las compras de MP/empaques y devolvía el stock a los
    # valores fijos del 2026-05-04, perdiendo todos los movimientos posteriores.
    flash('La restauración del backup del 2026-05-04 está desactivada porque borraba compras y stock actuales. '
          'Corrige diferencias con un ajuste por conteo físico en cada inventario.', 'warning')
    return redirect(url_for('admin_estado'))

@app.route('/admin/estado')
def admin_estado():
    db = get_db()
    try:
        tablas = {
            'productos':          db.execute("SELECT COUNT(*) as n FROM productos").fetchone()['n'],
            'materias_primas':    db.execute("SELECT COUNT(*) as n FROM materias_primas").fetchone()['n'],
            'lotes_produccion':   db.execute("SELECT COUNT(*) as n FROM lotes_produccion").fetchone()['n'],
            'compras_mp':         db.execute("SELECT COUNT(*) as n FROM compras_mp").fetchone()['n'],
            'compras_empaque':    db.execute("SELECT COUNT(*) as n FROM compras_empaque").fetchone()['n'],
            'compras_bodega':     db.execute("SELECT COUNT(*) as n FROM compras_bodega").fetchone()['n'],
            'articulos_bodega':   db.execute("SELECT COUNT(*) as n FROM articulos_bodega").fetchone()['n'],
            'movimientos_bodega': db.execute("SELECT COUNT(*) as n FROM movimientos_bodega").fetchone()['n'],
            'operarios':          db.execute("SELECT COUNT(*) as n FROM operarios").fetchone()['n'],
        }
        migraciones = db.execute(
            "SELECT nombre, aplicado_en FROM schema_migrations ORDER BY id"
        ).fetchall()
        ok = True
    except Exception as e:
        tablas = {}
        migraciones = []
        ok = False
    db.close()
    return render_template('admin_estado.html', tablas=tablas, migraciones=migraciones, ok=ok, use_pg=USE_PG)

TABLAS_EXPORTACION_COMPLETA = [
    'productos', 'formula_grupos', 'formula_ingredientes', 'materias_primas', 'tipos_empaque', 'articulos_bodega',
    'operarios', 'lotes_produccion', 'lote_operarios', 'lote_consumo_mp', 'lote_consumo_empaque',
    'envasado_sesiones', 'envasado_operarios', 'envasado_consumo_empaque', 'envasado_avances',
    'envasado_tanque', 'envasado_tanque_eventos',
    'compras_mp', 'compras_empaque', 'compras_bodega',
    'movimientos_mp', 'movimientos_empaque', 'movimientos_producto', 'movimientos_bodega',
    'eventos', 'checklist_items', 'log_actividad', 'schema_migrations',
]

@app.route('/admin/exportar-completo')
@admin_required
def admin_exportar_completo():
    """Copia de solo lectura de TODAS las tablas (sin contraseñas) para conciliar o respaldar."""
    db = get_db()
    datos = {'exportado_en': datetime.now().isoformat(), 'version': 'EasyClean Pro — exportación completa'}
    for tabla in TABLAS_EXPORTACION_COMPLETA:
        try:
            datos[tabla] = [dict(zip(r.keys(), r)) for r in db.execute(f"SELECT * FROM {tabla} ORDER BY 1").fetchall()]
        except Exception as e:
            db.rollback()
            datos[tabla] = {'error': str(e)}
    datos['usuarios'] = [dict(zip(r.keys(), r)) for r in
                         db.execute("SELECT id, username, nombre, rol, activo FROM usuarios ORDER BY id").fetchall()]
    db.close()
    from flask import Response
    nombre_archivo = f'easyclean_completo_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
    return Response(
        json.dumps(datos, ensure_ascii=False, indent=2, default=str),
        mimetype='application/json',
        headers={'Content-Disposition': f'attachment; filename={nombre_archivo}'}
    )

@app.route('/admin/exportar')
@admin_required
def admin_exportar():
    db = get_db()
    def rows(query, params=()):
        return [dict(zip(r.keys(), r)) for r in db.execute(query, params).fetchall()]

    datos = {
        'exportado_en': datetime.now().isoformat(),
        'version': 'EasyClean Pro v1',
        'lotes_produccion': rows("""
            SELECT lp.*, p.nombre as producto_nombre
            FROM lotes_produccion lp JOIN productos p ON p.id=lp.producto_id
            ORDER BY lp.id
        """),
        'compras_mp': rows("""
            SELECT c.*, mp.nombre as mp_nombre
            FROM compras_mp c JOIN materias_primas mp ON mp.id=c.materia_prima_id
            ORDER BY c.id
        """),
        'compras_empaque': rows("""
            SELECT c.*, te.nombre as empaque_nombre
            FROM compras_empaque c JOIN tipos_empaque te ON te.id=c.tipo_empaque_id
            ORDER BY c.id
        """),
        'compras_bodega': rows("""
            SELECT cb.*, ab.nombre as articulo_nombre
            FROM compras_bodega cb JOIN articulos_bodega ab ON ab.id=cb.articulo_id
            ORDER BY cb.id
        """),
        'movimientos_bodega': rows("""
            SELECT m.*, a.nombre as articulo_nombre
            FROM movimientos_bodega m JOIN articulos_bodega a ON a.id=m.articulo_id
            ORDER BY m.id
        """),
        'stock_materias_primas': rows(
            "SELECT id, nombre, unidad, stock_actual, stock_minimo, activo FROM materias_primas ORDER BY nombre"
        ),
        'stock_empaques': rows("""
            SELECT te.id, te.nombre, te.stock_actual, te.stock_minimo, p.nombre as producto
            FROM tipos_empaque te LEFT JOIN productos p ON p.id=te.producto_id ORDER BY te.nombre
        """),
        'stock_bodega': rows(
            "SELECT id, nombre, categoria, unidad, stock_actual, stock_minimo FROM articulos_bodega WHERE activo=1 ORDER BY nombre"
        ),
        'operarios': rows("SELECT id, nombre, cedula, cargo, activo FROM operarios ORDER BY nombre"),
    }
    db.close()

    nombre_archivo = f'easyclean_backup_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
    from flask import Response
    return Response(
        json.dumps(datos, ensure_ascii=False, indent=2, default=str),
        mimetype='application/json',
        headers={'Content-Disposition': f'attachment; filename={nombre_archivo}'}
    )

# ─── Startup ──────────────────────────────────────────────────────────────────
# Inicializar DB al arrancar (necesario para Gunicorn en Railway)
try:
    init_db()
except Exception as e:
    print(f"DB init warning: {e}")

# ─── Main ─────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=5050)
