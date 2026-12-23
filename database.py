import os
import sqlite3
import re
from datetime import datetime, timedelta

DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
_url_lower = DATABASE_URL.lower()
USE_PG = bool(DATABASE_URL) and (
    _url_lower.startswith('postgresql') or
    _url_lower.startswith('postgres:')
) and not DATABASE_URL.startswith('${{')

print(f"[DB] DATABASE_URL configurada: {'Sí' if DATABASE_URL else 'No'}")
if DATABASE_URL:
    print(f"[DB] Primeros 30 chars: {DATABASE_URL[:30]!r}")
print(f"[DB] Motor seleccionado: {'PostgreSQL' if USE_PG else 'SQLite (local)'}")

# ─── Wrappers unificados ──────────────────────────────────────────────────────

class UnifiedCursor:
    """Cursor que soporta acceso por nombre y por índice en ambas bases de datos."""
    def __init__(self, cursor, is_pg=False):
        self._cur = cursor
        self._pg = is_pg

    def fetchone(self):
        row = self._cur.fetchone()
        if row is None:
            return None
        if self._pg and isinstance(row, dict):
            return _DictRow(row)
        return row

    def fetchall(self):
        rows = self._cur.fetchall()
        if self._pg:
            return [_DictRow(r) for r in rows]
        return rows

    def __iter__(self):
        for row in self._cur:
            if self._pg and isinstance(row, dict):
                yield _DictRow(row)
            else:
                yield row

class _DictRow:
    """Fila que soporta row['col'] y row[0]."""
    def __init__(self, data):
        self._data = dict(data)
        self._keys = list(self._data.keys())

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._data[self._keys[key]]
        return self._data[key]

    def keys(self):
        return self._keys

    def __iter__(self):
        return iter(self._data.values())

class UnifiedDB:
    """Conexión unificada SQLite / PostgreSQL."""

    def __init__(self):
        if USE_PG:
            import psycopg2
            import psycopg2.extras
            url = DATABASE_URL.replace('postgres://', 'postgresql://', 1)
            self._conn = psycopg2.connect(url, cursor_factory=psycopg2.extras.RealDictCursor)
            self._pg = True
        else:
            self._conn = sqlite3.connect('easyclean.db')
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._pg = False

    def _adapt(self, query):
        if not self._pg:
            return query
        # psycopg2 interpreta '%' como marcador: un LIKE '%Etiqueta%' literal fallaba con
        # "tuple index out of range". Se escapa antes de convertir los '?' en '%s'.
        query = query.replace('%', '%%').replace('?', '%s')
        # INSERT OR IGNORE -> INSERT ... ON CONFLICT DO NOTHING
        if re.search(r'INSERT\s+OR\s+IGNORE', query, re.IGNORECASE):
            query = re.sub(r'INSERT\s+OR\s+IGNORE\s+INTO', 'INSERT INTO', query, flags=re.IGNORECASE)
            query = query.rstrip().rstrip(';') + ' ON CONFLICT DO NOTHING'
        # AUTOINCREMENT no existe en PostgreSQL
        query = query.replace('AUTOINCREMENT', '')
        return query

    def execute(self, query, params=()):
        query = self._adapt(query)
        if self._pg:
            cur = self._conn.cursor()
            cur.execute(query, params)
            return UnifiedCursor(cur, is_pg=True)
        else:
            return self._conn.execute(query, params)

    def executemany(self, query, params_list):
        query = self._adapt(query)
        if self._pg:
            cur = self._conn.cursor()
            for p in params_list:
                cur.execute(query, p)
        else:
            self._conn.executemany(query, params_list)

    def last_id(self):
        """Retorna el ID del último INSERT."""
        if self._pg:
            cur = self._conn.cursor()
            cur.execute("SELECT lastval()")
            row = cur.fetchone()
            return list(row.values())[0] if isinstance(row, dict) else row[0]
        else:
            return self._conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    def commit(self):
        self._conn.commit()

    def rollback(self):
        """En PostgreSQL, un error dentro de una transacción la deja 'abortada' —
        cualquier siguiente execute() vuelve a fallar hasta hacer rollback().
        Necesario después de capturar una excepción esperada (ej. ALTER TABLE
        sobre una columna que ya existe) para poder seguir usando la conexión."""
        try:
            self._conn.rollback()
        except Exception:
            pass

    def close(self):
        self._conn.close()

def get_db():
    return UnifiedDB()

# ─── Schemas ──────────────────────────────────────────────────────────────────

SCHEMA_SQLITE = '''
    CREATE TABLE IF NOT EXISTS productos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        tamano_envase_ml INTEGER NOT NULL,
        litros_por_lote REAL NOT NULL,
        unidades_por_lote INTEGER NOT NULL,
        descripcion TEXT,
        prefijo_lote TEXT
    );
    CREATE TABLE IF NOT EXISTS materias_primas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL UNIQUE,
        unidad TEXT NOT NULL,
        stock_actual REAL DEFAULT 0,
        stock_minimo REAL DEFAULT 5,
        proveedor TEXT,
        activo INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS formula_ingredientes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        producto_id INTEGER NOT NULL,
        materia_prima_id INTEGER NOT NULL,
        cantidad REAL NOT NULL,
        unidad TEXT NOT NULL,
        FOREIGN KEY (producto_id) REFERENCES productos(id),
        FOREIGN KEY (materia_prima_id) REFERENCES materias_primas(id)
    );
    CREATE TABLE IF NOT EXISTS tipos_empaque (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        producto_id INTEGER,
        stock_actual INTEGER DEFAULT 0,
        stock_minimo INTEGER DEFAULT 100,
        FOREIGN KEY (producto_id) REFERENCES productos(id)
    );
    CREATE TABLE IF NOT EXISTS operarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        cedula TEXT,
        cargo TEXT DEFAULT 'Operario',
        activo INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS lotes_produccion (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        codigo_lote TEXT UNIQUE NOT NULL,
        producto_id INTEGER NOT NULL,
        fecha_produccion TEXT NOT NULL,
        hora_inicio TEXT,
        hora_fin TEXT,
        num_lotes INTEGER DEFAULT 1,
        unidades_producidas INTEGER,
        unidades_ingresadas INTEGER,
        estado TEXT DEFAULT 'Completado',
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (producto_id) REFERENCES productos(id)
    );
    CREATE TABLE IF NOT EXISTS lote_operarios (
        lote_id INTEGER NOT NULL,
        operario_id INTEGER NOT NULL,
        PRIMARY KEY (lote_id, operario_id),
        FOREIGN KEY (lote_id) REFERENCES lotes_produccion(id),
        FOREIGN KEY (operario_id) REFERENCES operarios(id)
    );
    CREATE TABLE IF NOT EXISTS lote_consumo_mp (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        lote_id INTEGER NOT NULL,
        materia_prima_id INTEGER NOT NULL,
        cantidad_usada REAL NOT NULL,
        unidad TEXT NOT NULL,
        FOREIGN KEY (lote_id) REFERENCES lotes_produccion(id),
        FOREIGN KEY (materia_prima_id) REFERENCES materias_primas(id)
    );
    CREATE TABLE IF NOT EXISTS lote_consumo_empaque (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        lote_id INTEGER NOT NULL,
        tipo_empaque_id INTEGER NOT NULL,
        cantidad_usada INTEGER NOT NULL,
        FOREIGN KEY (lote_id) REFERENCES lotes_produccion(id),
        FOREIGN KEY (tipo_empaque_id) REFERENCES tipos_empaque(id)
    );
    CREATE TABLE IF NOT EXISTS compras_mp (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        materia_prima_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        cantidad REAL NOT NULL,
        unidad TEXT NOT NULL,
        proveedor TEXT,
        precio_unitario REAL,
        precio_total REAL,
        numero_factura TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (materia_prima_id) REFERENCES materias_primas(id)
    );
    CREATE TABLE IF NOT EXISTS compras_empaque (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tipo_empaque_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        proveedor TEXT,
        precio_unitario REAL,
        precio_total REAL,
        numero_factura TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (tipo_empaque_id) REFERENCES tipos_empaque(id)
    );
    CREATE TABLE IF NOT EXISTS articulos_bodega (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        categoria TEXT DEFAULT 'General',
        unidad TEXT DEFAULT 'und',
        stock_actual INTEGER DEFAULT 0,
        stock_minimo INTEGER DEFAULT 10,
        descripcion TEXT,
        activo INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS movimientos_bodega (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        articulo_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (articulo_id) REFERENCES articulos_bodega(id)
    );
    CREATE TABLE IF NOT EXISTS compras_bodega (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        articulo_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        proveedor TEXT,
        precio_unitario REAL,
        precio_total REAL,
        numero_factura TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (articulo_id) REFERENCES articulos_bodega(id)
    );
    CREATE TABLE IF NOT EXISTS schema_migrations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL UNIQUE,
        aplicado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        nombre TEXT NOT NULL,
        rol TEXT DEFAULT 'viewer',
        activo INTEGER DEFAULT 1,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS log_actividad (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT,
        accion TEXT NOT NULL,
        modulo TEXT NOT NULL,
        descripcion TEXT,
        fecha_hora TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS formula_grupos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL UNIQUE,
        descripcion TEXT
    );
    CREATE TABLE IF NOT EXISTS envasado_tanque (
        id INTEGER PRIMARY KEY,
        lote_id INTEGER,
        producto_id INTEGER,
        formula_grupo_id INTEGER,
        litros_actuales REAL DEFAULT 0,
        actualizado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (lote_id) REFERENCES lotes_produccion(id),
        FOREIGN KEY (producto_id) REFERENCES productos(id),
        FOREIGN KEY (formula_grupo_id) REFERENCES formula_grupos(id)
    );
    CREATE TABLE IF NOT EXISTS envasado_tanque_eventos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tipo TEXT NOT NULL,
        fecha_hora TEXT NOT NULL,
        usuario TEXT,
        observaciones TEXT
    );
    CREATE TABLE IF NOT EXISTS envasado_sesiones (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        codigo_sesion TEXT UNIQUE NOT NULL,
        lote_id INTEGER NOT NULL,
        producto_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        hora_inicio TEXT,
        hora_fin TEXT,
        litros_agregados REAL NOT NULL,
        unidades_teoricas INTEGER,
        unidades_envasadas INTEGER NOT NULL,
        unidades_etiquetadas INTEGER,
        unidades_almacenadas INTEGER,
        fase_actual TEXT DEFAULT 'Envasado',
        fecha_envasado TEXT,
        fecha_etiquetado TEXT,
        fecha_almacenamiento TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (lote_id) REFERENCES lotes_produccion(id),
        FOREIGN KEY (producto_id) REFERENCES productos(id)
    );
    CREATE TABLE IF NOT EXISTS envasado_operarios (
        envasado_id INTEGER NOT NULL,
        operario_id INTEGER NOT NULL,
        PRIMARY KEY (envasado_id, operario_id),
        FOREIGN KEY (envasado_id) REFERENCES envasado_sesiones(id),
        FOREIGN KEY (operario_id) REFERENCES operarios(id)
    );
    CREATE TABLE IF NOT EXISTS envasado_consumo_empaque (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        envasado_id INTEGER NOT NULL,
        tipo_empaque_id INTEGER NOT NULL,
        cantidad_usada INTEGER NOT NULL,
        FOREIGN KEY (envasado_id) REFERENCES envasado_sesiones(id),
        FOREIGN KEY (tipo_empaque_id) REFERENCES tipos_empaque(id)
    );
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario_id INTEGER NOT NULL,
        codigo TEXT NOT NULL,
        expira_en TEXT NOT NULL,
        usado INTEGER DEFAULT 0,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
    );
    CREATE TABLE IF NOT EXISTS eventos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        tipo TEXT NOT NULL,
        lugar_o_cliente TEXT,
        fecha_inicio TEXT NOT NULL,
        fecha_fin TEXT,
        responsable TEXT,
        estado TEXT DEFAULT 'Planeado',
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS checklist_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        tipo TEXT NOT NULL,
        producto_id INTEGER,
        articulo_bodega_id INTEGER,
        orden INTEGER DEFAULT 0,
        activo INTEGER DEFAULT 1,
        FOREIGN KEY (producto_id) REFERENCES productos(id),
        FOREIGN KEY (articulo_bodega_id) REFERENCES articulos_bodega(id)
    );
    CREATE TABLE IF NOT EXISTS movimientos_producto (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        producto_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        evento_id INTEGER,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (producto_id) REFERENCES productos(id),
        FOREIGN KEY (evento_id) REFERENCES eventos(id)
    );
    CREATE TABLE IF NOT EXISTS envasado_avances (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        envasado_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        etiquetadas INTEGER DEFAULT 0,
        almacenadas INTEGER DEFAULT 0,
        merma INTEGER DEFAULT 0,
        usuario TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (envasado_id) REFERENCES envasado_sesiones(id)
    );
    CREATE TABLE IF NOT EXISTS movimientos_mp (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        materia_prima_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad REAL NOT NULL,
        stock_resultante REAL,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (materia_prima_id) REFERENCES materias_primas(id)
    );
    CREATE TABLE IF NOT EXISTS movimientos_empaque (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tipo_empaque_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        stock_resultante INTEGER,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (tipo_empaque_id) REFERENCES tipos_empaque(id)
    );
'''

SCHEMA_PG = '''
    CREATE TABLE IF NOT EXISTS productos (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL,
        tamano_envase_ml INTEGER NOT NULL,
        litros_por_lote REAL NOT NULL,
        unidades_por_lote INTEGER NOT NULL,
        descripcion TEXT,
        prefijo_lote TEXT
    );
    CREATE TABLE IF NOT EXISTS materias_primas (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL UNIQUE,
        unidad TEXT NOT NULL,
        stock_actual REAL DEFAULT 0,
        stock_minimo REAL DEFAULT 5,
        proveedor TEXT,
        activo INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS formula_ingredientes (
        id SERIAL PRIMARY KEY,
        producto_id INTEGER NOT NULL,
        materia_prima_id INTEGER NOT NULL,
        cantidad REAL NOT NULL,
        unidad TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tipos_empaque (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL,
        producto_id INTEGER,
        stock_actual INTEGER DEFAULT 0,
        stock_minimo INTEGER DEFAULT 100
    );
    CREATE TABLE IF NOT EXISTS operarios (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL,
        cedula TEXT,
        cargo TEXT DEFAULT 'Operario',
        activo INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS lotes_produccion (
        id SERIAL PRIMARY KEY,
        codigo_lote TEXT UNIQUE NOT NULL,
        producto_id INTEGER NOT NULL,
        fecha_produccion TEXT NOT NULL,
        hora_inicio TEXT,
        hora_fin TEXT,
        num_lotes INTEGER DEFAULT 1,
        unidades_producidas INTEGER,
        unidades_ingresadas INTEGER,
        estado TEXT DEFAULT 'Completado',
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS lote_operarios (
        lote_id INTEGER NOT NULL,
        operario_id INTEGER NOT NULL,
        PRIMARY KEY (lote_id, operario_id)
    );
    CREATE TABLE IF NOT EXISTS lote_consumo_mp (
        id SERIAL PRIMARY KEY,
        lote_id INTEGER NOT NULL,
        materia_prima_id INTEGER NOT NULL,
        cantidad_usada REAL NOT NULL,
        unidad TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS lote_consumo_empaque (
        id SERIAL PRIMARY KEY,
        lote_id INTEGER NOT NULL,
        tipo_empaque_id INTEGER NOT NULL,
        cantidad_usada INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS compras_mp (
        id SERIAL PRIMARY KEY,
        materia_prima_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        cantidad REAL NOT NULL,
        unidad TEXT NOT NULL,
        proveedor TEXT,
        precio_unitario REAL,
        precio_total REAL,
        numero_factura TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS compras_empaque (
        id SERIAL PRIMARY KEY,
        tipo_empaque_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        proveedor TEXT,
        precio_unitario REAL,
        precio_total REAL,
        numero_factura TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS articulos_bodega (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL,
        categoria TEXT DEFAULT 'General',
        unidad TEXT DEFAULT 'und',
        stock_actual INTEGER DEFAULT 0,
        stock_minimo INTEGER DEFAULT 10,
        descripcion TEXT,
        activo INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS movimientos_bodega (
        id SERIAL PRIMARY KEY,
        articulo_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS compras_bodega (
        id SERIAL PRIMARY KEY,
        articulo_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        proveedor TEXT,
        precio_unitario REAL,
        precio_total REAL,
        numero_factura TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS schema_migrations (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL UNIQUE,
        aplicado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS usuarios (
        id SERIAL PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        nombre TEXT NOT NULL,
        rol TEXT DEFAULT 'viewer',
        activo INTEGER DEFAULT 1,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS log_actividad (
        id SERIAL PRIMARY KEY,
        usuario TEXT,
        accion TEXT NOT NULL,
        modulo TEXT NOT NULL,
        descripcion TEXT,
        fecha_hora TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS formula_grupos (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL UNIQUE,
        descripcion TEXT
    );
    CREATE TABLE IF NOT EXISTS envasado_tanque (
        id INTEGER PRIMARY KEY,
        lote_id INTEGER,
        producto_id INTEGER,
        formula_grupo_id INTEGER,
        litros_actuales REAL DEFAULT 0,
        actualizado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS envasado_tanque_eventos (
        id SERIAL PRIMARY KEY,
        tipo TEXT NOT NULL,
        fecha_hora TEXT NOT NULL,
        usuario TEXT,
        observaciones TEXT
    );
    CREATE TABLE IF NOT EXISTS envasado_sesiones (
        id SERIAL PRIMARY KEY,
        codigo_sesion TEXT UNIQUE NOT NULL,
        lote_id INTEGER NOT NULL,
        producto_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        hora_inicio TEXT,
        hora_fin TEXT,
        litros_agregados REAL NOT NULL,
        unidades_teoricas INTEGER,
        unidades_envasadas INTEGER NOT NULL,
        unidades_etiquetadas INTEGER,
        unidades_almacenadas INTEGER,
        fase_actual TEXT DEFAULT 'Envasado',
        fecha_envasado TEXT,
        fecha_etiquetado TEXT,
        fecha_almacenamiento TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS envasado_operarios (
        envasado_id INTEGER NOT NULL,
        operario_id INTEGER NOT NULL,
        PRIMARY KEY (envasado_id, operario_id)
    );
    CREATE TABLE IF NOT EXISTS envasado_consumo_empaque (
        id SERIAL PRIMARY KEY,
        envasado_id INTEGER NOT NULL,
        tipo_empaque_id INTEGER NOT NULL,
        cantidad_usada INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
        id SERIAL PRIMARY KEY,
        usuario_id INTEGER NOT NULL,
        codigo TEXT NOT NULL,
        expira_en TEXT NOT NULL,
        usado INTEGER DEFAULT 0,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS eventos (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL,
        tipo TEXT NOT NULL,
        lugar_o_cliente TEXT,
        fecha_inicio TEXT NOT NULL,
        fecha_fin TEXT,
        responsable TEXT,
        estado TEXT DEFAULT 'Planeado',
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS checklist_items (
        id SERIAL PRIMARY KEY,
        nombre TEXT NOT NULL,
        tipo TEXT NOT NULL,
        producto_id INTEGER,
        articulo_bodega_id INTEGER,
        orden INTEGER DEFAULT 0,
        activo INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS movimientos_producto (
        id SERIAL PRIMARY KEY,
        producto_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        evento_id INTEGER,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS envasado_avances (
        id SERIAL PRIMARY KEY,
        envasado_id INTEGER NOT NULL,
        fecha TEXT NOT NULL,
        etiquetadas INTEGER DEFAULT 0,
        almacenadas INTEGER DEFAULT 0,
        merma INTEGER DEFAULT 0,
        usuario TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS movimientos_mp (
        id SERIAL PRIMARY KEY,
        materia_prima_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad REAL NOT NULL,
        stock_resultante REAL,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS movimientos_empaque (
        id SERIAL PRIMARY KEY,
        tipo_empaque_id INTEGER NOT NULL,
        tipo TEXT NOT NULL,
        cantidad INTEGER NOT NULL,
        stock_resultante INTEGER,
        fecha TEXT NOT NULL,
        motivo TEXT,
        referencia TEXT,
        responsable TEXT,
        observaciones TEXT,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );
'''

# ─── Migraciones de datos ────────────────────────────────────────────────────
# Cada migración se ejecuta UNA SOLA VEZ y queda registrada en schema_migrations.
# Los datos ya cargados por el equipo NUNCA se borran ni se duplican.

def _has_migration(db, nombre):
    try:
        row = db.execute(
            "SELECT id FROM schema_migrations WHERE nombre=?", (nombre,)
        ).fetchone()
        return row is not None
    except Exception:
        return False

def _record_migration(db, nombre):
    db.execute(
        "INSERT OR IGNORE INTO schema_migrations (nombre) VALUES (?)", (nombre,)
    )

def _mig_v001_datos_iniciales(db):
    """Productos, materias primas, fórmulas y empaques iniciales."""
    n = db.execute("SELECT COUNT(*) as n FROM productos").fetchone()['n']
    if n > 0:
        return  # Ya hay datos, no tocar nada

    db.executemany(
        "INSERT INTO productos (nombre, tamano_envase_ml, litros_por_lote, unidades_por_lote, descripcion, prefijo_lote) VALUES (?,?,?,?,?,?)",
        [
            ('Suelas y Sintéticos', 120, 80, 666, 'Limpiador para suelas y materiales sintéticos', 'SS'),
            ('Material Textil', 160, 80, 500, 'Limpiador para telas y materiales textiles', 'MT'),
            ('Icon White (Suelas Amarillas)', 120, 14.985, 100, 'Blanqueador especial para suelas amarillas', 'IW'),
        ]
    )
    db.commit()

    mps = [
        ('Sal', 'kg', 0, 5),
        ('LESS', 'kg', 0, 20),
        ('Agua', 'kg', 0, 100),
        ('DBL', 'kg', 0, 10),
        ('Poliacrilato de Sodio', 'g', 0, 500),
        ('Conservante', 'kg', 0, 1),
        ('LESS @ 28%', 'kg', 0, 10),
        ('Betaína', 'kg', 0, 5),
        ('Glicerina', 'kg', 0, 5),
        ('Propilenglicol', 'kg', 0, 3),
        ('EDTA', 'g', 0, 300),
        ('Peróxido de Hidrógeno al 50%', 'kg', 0, 5),
        ('Goma Xantan', 'g', 0, 500),
        ('Nonilfenol', 'g', 0, 400),
    ]
    db.executemany(
        "INSERT INTO materias_primas (nombre, unidad, stock_actual, stock_minimo) VALUES (?,?,?,?)",
        mps
    )
    db.commit()

    prod_rows = db.execute("SELECT id, nombre FROM productos").fetchall()
    mp_rows   = db.execute("SELECT id, nombre FROM materias_primas").fetchall()
    prod = {r['nombre']: r['id'] for r in prod_rows}
    mp   = {r['nombre']: r['id'] for r in mp_rows}

    formulas = [
        (prod['Suelas y Sintéticos'], mp['Sal'], 2.17, 'kg'),
        (prod['Suelas y Sintéticos'], mp['LESS'], 17.38, 'kg'),
        (prod['Suelas y Sintéticos'], mp['Agua'], 54.27, 'kg'),
        (prod['Suelas y Sintéticos'], mp['DBL'], 6.19, 'kg'),
        (prod['Suelas y Sintéticos'], mp['Poliacrilato de Sodio'], 120, 'g'),
        (prod['Suelas y Sintéticos'], mp['Conservante'], 120, 'g'),
        (prod['Material Textil'], mp['LESS @ 28%'], 7.91, 'kg'),
        (prod['Material Textil'], mp['Agua'], 58.90, 'kg'),
        (prod['Material Textil'], mp['Betaína'], 4.74, 'kg'),
        (prod['Material Textil'], mp['DBL'], 4.34, 'kg'),
        (prod['Material Textil'], mp['Glicerina'], 1.58, 'kg'),
        (prod['Material Textil'], mp['Propilenglicol'], 2.37, 'kg'),
        (prod['Material Textil'], mp['Conservante'], 158, 'g'),
        (prod['Material Textil'], mp['EDTA'], 160, 'g'),
        (prod['Material Textil'], mp['Poliacrilato de Sodio'], 77, 'g'),
        (prod['Icon White (Suelas Amarillas)'], mp['Peróxido de Hidrógeno al 50%'], 4.5, 'kg'),
        (prod['Icon White (Suelas Amarillas)'], mp['Glicerina'], 600, 'g'),
        (prod['Icon White (Suelas Amarillas)'], mp['Goma Xantan'], 450, 'g'),
        (prod['Icon White (Suelas Amarillas)'], mp['Nonilfenol'], 300, 'g'),
        (prod['Icon White (Suelas Amarillas)'], mp['Conservante'], 10, 'ml'),
        (prod['Icon White (Suelas Amarillas)'], mp['Agua'], 9.135, 'kg'),
    ]
    db.executemany(
        "INSERT INTO formula_ingredientes (producto_id, materia_prima_id, cantidad, unidad) VALUES (?,?,?,?)",
        formulas
    )

    empaques = [
        ('Envase 120ml (Suelas)', prod['Suelas y Sintéticos'], 0, 500),
        ('Subtapa (Suelas)', prod['Suelas y Sintéticos'], 0, 500),
        ('Tapa (Suelas)', prod['Suelas y Sintéticos'], 0, 500),
        ('Etiqueta Suelas y Sintéticos', prod['Suelas y Sintéticos'], 0, 500),
        ('Envase 160ml (Textil)', prod['Material Textil'], 0, 300),
        ('Etiqueta Material Textil', prod['Material Textil'], 0, 300),
        ('Envase 120ml (Icon White)', prod['Icon White (Suelas Amarillas)'], 0, 100),
        ('Etiqueta Icon White', prod['Icon White (Suelas Amarillas)'], 0, 100),
    ]
    db.executemany(
        "INSERT INTO tipos_empaque (nombre, producto_id, stock_actual, stock_minimo) VALUES (?,?,?,?)",
        empaques
    )
    db.commit()

def _mig_v002_articulos_bodega(db):
    """Artículos iniciales de bodega — solo inserta si no existen."""
    articulos = [
        ('Bolsa de Kit',      'Bolsas',   'und', 50),
        ('Bolsa de Boutique', 'Bolsas',   'und', 50),
        ('Bolsa de Celofán',  'Bolsas',   'und', 100),
        ('Cepillo de Suelas', 'Cepillos', 'und', 20),
        ('Cepillo de Tela',   'Cepillos', 'und', 20),
    ]
    for nombre, cat, unidad, minimo in articulos:
        existe = db.execute(
            "SELECT id FROM articulos_bodega WHERE nombre=?", (nombre,)
        ).fetchone()
        if not existe:
            db.execute(
                "INSERT INTO articulos_bodega (nombre, categoria, unidad, stock_actual, stock_minimo) VALUES (?,?,?,?,?)",
                (nombre, cat, unidad, 0, minimo)
            )

def _mig_v003_usuarios(db):
    """Crea el usuario administrador inicial."""
    from werkzeug.security import generate_password_hash
    existe = db.execute("SELECT id FROM usuarios WHERE username=?", ('admin',)).fetchone()
    if not existe:
        db.execute(
            "INSERT INTO usuarios (username, password_hash, nombre, rol) VALUES (?,?,?,?)",
            ('admin', generate_password_hash('EasyClean2025!'), 'Administrador', 'admin')
        )

# ─── Lista maestra de migraciones ────────────────────────────────────────────
# Para agregar cambios futuros: añadir una nueva tupla al final de esta lista.
# NUNCA modificar ni eliminar las entradas existentes.

def _mig_v004_restore_backup_20260504(db):
    """Restaura el backup del 2026-05-04: compras, stocks y operarios."""

    # ── Stock de Materias Primas ─────────────────────────────────────────────
    # Valores exactos del backup exportado el 2026-05-04
    stock_mp = [
        (1,   0.0),   # Sal
        (2,  50.0),   # LESS
        (3,   0.0),   # Agua
        (4,  53.0),   # DBL
        (5,   0.0),   # Poliacrilato de Sodio
        (6,   0.0),   # Conservante
        (7,  50.0),   # LESS @ 28%
        (8,  30.0),   # Betaína
        (9,  20.0),   # Glicerina
        (10, 20.0),   # Propilenglicol
        (11,  0.0),   # EDTA
        (12,  0.0),   # Peróxido de Hidrógeno al 50%
        (13,  0.0),   # Goma Xantan
        (14,  0.0),   # Nonilfenol
    ]
    for mp_id, stock in stock_mp:
        db.execute("UPDATE materias_primas SET stock_actual=? WHERE id=?", (stock, mp_id))

    # ── Stock de Empaques ────────────────────────────────────────────────────
    stock_empaques = [
        (1,   0),   # Envase 120ml (Suelas)
        (2,   0),   # Subtapa (Suelas)
        (3,   0),   # Tapa (Suelas)
        (4,   0),   # Etiqueta Suelas y Sintéticos
        (5,   0),   # Envase 160ml (Textil)
        (6,   0),   # Etiqueta Material Textil
        (7, 120),   # Envase 120ml (Icon White)
        (8,   0),   # Etiqueta Icon White
    ]
    for emp_id, stock in stock_empaques:
        db.execute("UPDATE tipos_empaque SET stock_actual=? WHERE id=?", (stock, emp_id))

    # ── Stock de Bodega ──────────────────────────────────────────────────────
    stock_bodega = [
        (1, 0),   # Bolsa de Kit
        (2, 0),   # Bolsa de Boutique
        (3, 0),   # Bolsa de Celofán
        (4, 0),   # Cepillo de Suelas
        (5, 0),   # Cepillo de Tela
    ]
    for art_id, stock in stock_bodega:
        db.execute("UPDATE articulos_bodega SET stock_actual=? WHERE id=?", (stock, art_id))

    # ── Operarios ────────────────────────────────────────────────────────────
    operarios = [
        ('YOSETH PORTA',  '1045771471', 'Jefe de Producción', 1),
        ('KEINER GARCIA', '1043443183', 'Operario',            1),
    ]
    for nombre, cedula, cargo, activo in operarios:
        existe = db.execute(
            "SELECT id FROM operarios WHERE cedula=?", (cedula,)
        ).fetchone()
        if not existe:
            db.execute(
                "INSERT OR IGNORE INTO operarios (nombre, cedula, cargo, activo) VALUES (?,?,?,?)",
                (nombre, cedula, cargo, activo)
            )

    # ── Compras de Materias Primas ───────────────────────────────────────────
    # Solo restaurar si la tabla está vacía (evita duplicados)
    n_compras_mp = db.execute("SELECT COUNT(*) as n FROM compras_mp").fetchone()['n']
    if n_compras_mp == 0:
        compras_mp = [
            (4,  '2026-04-27', 53.0, 'kg', 'UNIQUIMICOS SAS',  6386.0,  338487.0, 'FAC-UNIQ-001', ''),
            (8,  '2026-04-27', 30.0, 'kg', 'UNIQUIMICOS SAS',  7563.0,  226890.0, 'FAC-UNIQ-002', ''),
            (9,  '2026-04-27', 20.0, 'kg', 'UNIQUIMICOS SAS', 10924.0,  218487.0, 'FAC-UNIQ-003', ''),
            (10, '2026-04-27', 20.0, 'kg', 'UNIQUIMICOS SAS', 11008.0,  220168.0, 'FAC-UNIQ-004', ''),
            (2,  '2026-04-27', 50.0, 'kg', 'UNIQUIMICOS SAS',  5462.0,  546218.0, 'FAC-UNIQ-005', ''),
            (7,  '2026-04-27', 50.0, 'kg', 'UNIQUIMICOS SAS',  5462.0,  546218.0, 'FAC-UNIQ-006', ''),
        ]
        for mp_id, fecha, cantidad, unidad, prov, pu, pt, factura, obs in compras_mp:
            db.execute("""
                INSERT INTO compras_mp
                (materia_prima_id, fecha, cantidad, unidad, proveedor,
                 precio_unitario, precio_total, numero_factura, observaciones)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, (mp_id, fecha, cantidad, unidad, prov, pu, pt, factura, obs))

    # ── Compras de Empaques ──────────────────────────────────────────────────
    n_compras_emp = db.execute("SELECT COUNT(*) as n FROM compras_empaque").fetchone()['n']
    if n_compras_emp == 0:
        db.execute("""
            INSERT INTO compras_empaque
            (tipo_empaque_id, fecha, cantidad, proveedor,
             precio_unitario, precio_total, numero_factura, observaciones)
            VALUES (?,?,?,?,?,?,?,?)
        """, (7, '2026-04-30', 120, 'ENVASES DUQUE SALDARRIAGA.SAS.',
              738655.0, 105585.0, 'FAC-ENVDUQ-001', ''))


def _mig_v005_fases_produccion(db):
    """Añade columnas de fases al flujo de producción."""
    cols = [
        ("fase_actual",           "TEXT DEFAULT 'Control Calidad'"),
        ("fecha_control_calidad", "TEXT"),
        ("fecha_envasado",        "TEXT"),
        ("fecha_etiquetado",      "TEXT"),
        ("fecha_almacenamiento",  "TEXT"),
    ]
    for col_name, col_def in cols:
        try:
            db.execute(f"ALTER TABLE lotes_produccion ADD COLUMN {col_name} {col_def}")
            db.commit()
        except Exception:
            pass  # La columna ya existe
    # Lotes ya completados → marcarlos como Almacenados (ya están en bodega)
    db.execute("""
        UPDATE lotes_produccion
        SET fase_actual = 'Almacenado'
        WHERE estado = 'Completado'
    """)
    db.commit()


def _mig_v006_restore_backup_20260531(db):
    """Restaura datos reales del backup 2026-05-31: lotes, stocks actualizados, compras y movimientos de bodega."""

    # ── Stocks reales de Materias Primas (al 31/05/2026) ────────────────────
    stock_mp = [
        (1,   -2.17),    # Sal
        (2,   32.62),    # LESS
        (3, 4995.37),    # Agua
        (4,   42.47),    # DBL
        (5,  -197.0),    # Poliacrilato de Sodio
        (6,   -0.278),   # Conservante
        (7,   42.09),    # LESS @ 28%
        (8,   25.26),    # Betaína
        (9,   18.42),    # Glicerina
        (10,  17.63),    # Propilenglicol
        (11, -160.0),    # EDTA
        (12,   0.0),     # Peróxido de Hidrógeno al 50%
        (13,   0.0),     # Goma Xantan
        (14,   0.0),     # Nonilfenol
    ]
    for mp_id, stock in stock_mp:
        db.execute("UPDATE materias_primas SET stock_actual=? WHERE id=?", (stock, mp_id))

    # ── Stocks reales de Empaques (al 31/05/2026) ────────────────────────────
    stock_empaques = [
        (1, -666),   # Envase 120ml (Suelas)
        (2, -666),   # Subtapa (Suelas)
        (3, -666),   # Tapa (Suelas)
        (4, -666),   # Etiqueta Suelas y Sintéticos
        (5, -400),   # Envase 160ml (Textil)
        (6, -400),   # Etiqueta Material Textil
        (7,  120),   # Envase 120ml (Icon White)
        (8,    0),   # Etiqueta Icon White
    ]
    for emp_id, stock in stock_empaques:
        db.execute("UPDATE tipos_empaque SET stock_actual=? WHERE id=?", (stock, emp_id))

    # ── Stock real de Bodega (al 31/05/2026) ─────────────────────────────────
    db.execute("UPDATE articulos_bodega SET stock_actual=500 WHERE id=1")  # Bolsa de Kit

    # ── Lotes de Producción ──────────────────────────────────────────────────
    lotes = [
        ('SS-20260519-001', 1, '2026-05-19', '10:00', '12:00', 1, 660, 650,
         'Parcial', 'AUN NO SE LLEVAN LOS PRODUCTOS A BODEGA',
         'Control Calidad', None, None, None, None),
        ('MT-20260526-001', 2, '2026-05-19', '13:00', '16:00', 1, 400, 350,
         'En Proceso', '',
         'Envasado', '2026-05-26 14:13', None, None, None),
    ]
    for lote in lotes:
        existe = db.execute(
            "SELECT id FROM lotes_produccion WHERE codigo_lote=?", (lote[0],)
        ).fetchone()
        if not existe:
            db.execute("""
                INSERT INTO lotes_produccion
                (codigo_lote, producto_id, fecha_produccion, hora_inicio, hora_fin,
                 num_lotes, unidades_producidas, unidades_ingresadas, estado, observaciones,
                 fase_actual, fecha_control_calidad, fecha_envasado, fecha_etiquetado, fecha_almacenamiento)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, lote)

    # ── Compra de Bodega (BOLSAS JEFFER) ─────────────────────────────────────
    existe_cb = db.execute(
        "SELECT id FROM compras_bodega WHERE numero_factura='FAC-BLSJEFF-001'"
    ).fetchone()
    if not existe_cb:
        db.execute("""
            INSERT INTO compras_bodega
            (articulo_id, fecha, cantidad, proveedor, precio_unitario, precio_total, numero_factura, observaciones)
            VALUES (?,?,?,?,?,?,?,?)
        """, (1, '2026-05-26', 500, 'BOLSAS JEFFER S.A.S', 660.0, 330000.0, 'FAC-BLSJEFF-001', ''))

    # ── Movimiento de Bodega (entrada Bolsas de Kit) ──────────────────────────
    existe_mv = db.execute(
        "SELECT id FROM movimientos_bodega WHERE referencia='FAC-BLSJEFF-001'"
    ).fetchone()
    if not existe_mv:
        db.execute("""
            INSERT INTO movimientos_bodega
            (articulo_id, tipo, cantidad, fecha, motivo, referencia, responsable, observaciones)
            VALUES (?,?,?,?,?,?,?,?)
        """, (1, 'Entrada', 500, '2026-05-26', 'Compra', 'FAC-BLSJEFF-001', 'BOLSAS JEFFER S.A.S', ''))

    db.commit()


def _backfill_lotes_legacy(db):
    """
    Convierte lotes_produccion creados antes del flujo de dos fases en el
    nuevo modelo: litros_producidos/formula_grupo_id en el lote, y una
    envasado_sesion retroactiva para los que ya habían avanzado de fase.
    No se inventa merma: unidades_etiquetadas/almacenadas se copian del
    mismo conteo que unidades_producidas/ingresadas, porque el sistema
    anterior nunca registró un conteo real por fase.
    """
    lotes = db.execute("""
        SELECT lp.*, p.litros_por_lote, p.formula_grupo_id AS prod_grupo_id
        FROM lotes_produccion lp JOIN productos p ON p.id = lp.producto_id
        WHERE lp.litros_producidos IS NULL
    """).fetchall()

    for lote in lotes:
        litros = (lote['litros_por_lote'] or 0) * (lote['num_lotes'] or 1)
        fase = lote['fase_actual'] or 'Control Calidad'
        avanzado = fase in ('Envasado', 'Etiquetado', 'Almacenado')

        db.execute("""
            UPDATE lotes_produccion
            SET litros_producidos=?, formula_grupo_id=?
            WHERE id=?
        """, (litros, lote['prod_grupo_id'], lote['id']))

        ya_tiene_sesion = db.execute(
            "SELECT id FROM envasado_sesiones WHERE lote_id=?", (lote['id'],)
        ).fetchone()
        if avanzado and not ya_tiene_sesion:
            uds = lote['unidades_producidas'] or 0
            uds_ing = lote['unidades_ingresadas'] or uds
            db.execute("""
                INSERT INTO envasado_sesiones
                (codigo_sesion, lote_id, producto_id, fecha, litros_agregados,
                 unidades_teoricas, unidades_envasadas, unidades_etiquetadas, unidades_almacenadas,
                 fase_actual, fecha_envasado, fecha_etiquetado, fecha_almacenamiento, observaciones)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                f"{lote['codigo_lote']}-E01", lote['id'], lote['producto_id'], lote['fecha_produccion'], litros,
                uds, uds,
                uds if fase in ('Etiquetado', 'Almacenado') else None,
                uds_ing if fase == 'Almacenado' else None,
                fase, lote['fecha_envasado'], lote['fecha_etiquetado'], lote['fecha_almacenamiento'],
                'Sesión generada automáticamente al migrar del flujo anterior — sin conteo real por fase (dato histórico).'
            ))


def _mig_v007_grupos_y_envasado(db):
    """
    Rediseña producción en dos fases desacopladas para TODOS los productos:
    Producción (mezcla, tanque sin límite) -> Envasado (embotellado, tanque de 20L).
    Añade 'grupo de fórmula' (Material Textil <-> Gamuza), crea Gamuza como
    producto real, y prepara el rol 'operario' + recuperación de contraseña.
    """
    # 1. Columnas nuevas en tablas existentes
    for tabla, col_name, col_def in [
        ("productos",         "formula_grupo_id",  "INTEGER"),
        ("lotes_produccion",  "litros_producidos",  "REAL"),
        ("lotes_produccion",  "formula_grupo_id",   "INTEGER"),
        ("tipos_empaque",     "categoria",          "TEXT"),
        ("usuarios",          "email",              "TEXT"),
        ("envasado_tanque",   "producto_id",         "INTEGER"),
    ]:
        try:
            db.execute(f"ALTER TABLE {tabla} ADD COLUMN {col_name} {col_def}")
            db.commit()
        except Exception:
            db.rollback()  # La columna ya existe — en PostgreSQL hay que limpiar la transacción abortada

    # 2. Backfill de categoria en empaques existentes
    db.execute("UPDATE tipos_empaque SET categoria='Etiqueta' WHERE categoria IS NULL AND nombre LIKE '%Etiqueta%'")
    db.execute("UPDATE tipos_empaque SET categoria='Envase' WHERE categoria IS NULL")
    db.commit()

    # 3. Grupo de fórmula compartido Material Textil <-> Gamuza
    grupo = db.execute("SELECT id FROM formula_grupos WHERE nombre=?", ('Base Textil-Gamuza',)).fetchone()
    if not grupo:
        db.execute("INSERT INTO formula_grupos (nombre, descripcion) VALUES (?,?)",
            ('Base Textil-Gamuza',
             'Material Textil y Gamuza se mezclan con la misma materia prima; solo cambia el tamaño de envase.'))
        db.commit()
        grupo = db.execute("SELECT id FROM formula_grupos WHERE nombre=?", ('Base Textil-Gamuza',)).fetchone()
    grupo_id = grupo['id']

    mt = db.execute("SELECT id FROM productos WHERE nombre=?", ('Material Textil',)).fetchone()
    if mt:
        db.execute("UPDATE productos SET formula_grupo_id=? WHERE id=?", (grupo_id, mt['id']))
        db.commit()

    # 4. Crear Gamuza si no existe, copiando la fórmula de Material Textil
    # Por nombre parecido: en producción el producto se llama "VELVET CLEAN GAMUZAS"
    gamuza = db.execute("SELECT id FROM productos WHERE LOWER(nombre) LIKE ?", ('%gamuza%',)).fetchone()
    if not gamuza:
        db.execute("""
            INSERT INTO productos (nombre, tamano_envase_ml, litros_por_lote, unidades_por_lote,
                                    descripcion, prefijo_lote, formula_grupo_id)
            VALUES (?,?,?,?,?,?,?)
        """, ('Gamuza', 110, 80, 727,
              'Limpiador para gamuza — comparte materia prima con Material Textil', 'GZ', grupo_id))
        db.commit()
        gamuza_id = db.last_id()

        if mt:
            for ing in db.execute(
                "SELECT materia_prima_id, cantidad, unidad FROM formula_ingredientes WHERE producto_id=?",
                (mt['id'],)
            ).fetchall():
                db.execute(
                    "INSERT INTO formula_ingredientes (producto_id, materia_prima_id, cantidad, unidad) VALUES (?,?,?,?)",
                    (gamuza_id, ing['materia_prima_id'], ing['cantidad'], ing['unidad'])
                )

        db.execute(
            "INSERT INTO tipos_empaque (nombre, producto_id, stock_actual, stock_minimo, categoria) VALUES (?,?,?,?,?)",
            ('Envase 110ml (Gamuza)', gamuza_id, 0, 300, 'Envase'))
        db.execute(
            "INSERT INTO tipos_empaque (nombre, producto_id, stock_actual, stock_minimo, categoria) VALUES (?,?,?,?,?)",
            ('Etiqueta Gamuza', gamuza_id, 0, 300, 'Etiqueta'))
        db.commit()

    # 5. Fila única del tanque de envasado (id=1, vacío)
    if not db.execute("SELECT id FROM envasado_tanque WHERE id=1").fetchone():
        db.execute(
            "INSERT INTO envasado_tanque (id, lote_id, producto_id, formula_grupo_id, litros_actuales) VALUES (1, NULL, NULL, NULL, 0)")
        db.commit()

    # 6. Backfill de lotes_produccion existentes -> litros/grupo + sesión retroactiva
    _backfill_lotes_legacy(db)
    db.commit()

    # 7. Marcar el tanque como "vaciado" justo después de la fecha más reciente de
    # datos históricos: las sesiones retroactivas del backfill no respetan el
    # límite físico de 20L (el concepto de tanque no existía antes), así que no
    # deben arrastrarse al cálculo en vivo del tanque. Se usa la fecha de los
    # datos (no la hora del reloj del servidor) para que cualquier sesión nueva
    # con fecha de hoy quede SIEMPRE después de esta frontera, sin importar a
    # qué hora del día se haya corrido esta migración.
    ya_vaciado = db.execute("SELECT id FROM envasado_tanque_eventos WHERE tipo='vaciado'").fetchone()
    if not ya_vaciado:
        ultima_fecha = db.execute(
            "SELECT MAX(fecha_produccion) as f FROM lotes_produccion"
        ).fetchone()['f'] or '2000-01-01'
        frontera = (datetime.strptime(ultima_fecha, '%Y-%m-%d') + timedelta(days=1)).strftime('%Y-%m-%d 00:00')
        db.execute(
            "INSERT INTO envasado_tanque_eventos (tipo, fecha_hora, usuario, observaciones) VALUES (?,?,?,?)",
            ('vaciado', frontera, 'sistema',
             'Frontera automática creada al migrar al flujo de dos fases — el tanque físico debe confirmarse vacío antes de la primera sesión nueva.')
        )
        db.commit()


def _mig_v008_ajuste_manual_lote(db):
    """Añade la marca de 'registro retroactivo / consumo ajustado a mano' a lotes_produccion."""
    try:
        db.execute("ALTER TABLE lotes_produccion ADD COLUMN consumo_ajustado_manual INTEGER DEFAULT 0")
        db.commit()
    except Exception:
        db.rollback()  # La columna ya existe — en PostgreSQL hay que limpiar la transacción abortada


def _mig_v009_eventos_ferias(db):
    """
    Inventario de producto terminado (stock_actual + movimientos_producto) y módulo
    de Eventos/Ferias: agrupa salidas/entradas de producto, demo, equipo y consumibles
    de montaje bajo un mismo evento (feria, evento corto, tienda en consignación, envío).
    """
    # 1. Columnas nuevas en tablas existentes
    for tabla, col_name, col_def in [
        ("productos",          "stock_actual", "INTEGER DEFAULT 0"),
        ("movimientos_bodega", "evento_id",    "INTEGER"),
    ]:
        try:
            db.execute(f"ALTER TABLE {tabla} ADD COLUMN {col_name} {col_def}")
            db.commit()
        except Exception:
            db.rollback()  # La columna ya existe — en PostgreSQL hay que limpiar la transacción abortada

    # 2. Artículos de bodega para el montaje de feria (reutiliza los que ya existen desde v002)
    def _asegurar_articulo(nombre, categoria):
        existe = db.execute("SELECT id FROM articulos_bodega WHERE nombre=?", (nombre,)).fetchone()
        if existe:
            return existe['id']
        db.execute(
            "INSERT INTO articulos_bodega (nombre, categoria, unidad, stock_actual, stock_minimo) VALUES (?,?,?,?,?)",
            (nombre, categoria, 'und', 0, 1)
        )
        db.commit()
        return db.last_id()

    articulos_nuevos = [
        ('Demo Suelas y Sintéticos',   'Demo'),
        ('Demo Material Textil',       'Demo'),
        ('Demo Gamuza',                'Demo'),
        ('Habladores',                 'Equipo Feria'),
        ('Paños para limpieza y demo', 'Equipo Feria'),
        ('Tazota para agua',           'Equipo Feria'),
        ('Zapato para exhibición',     'Equipo Feria'),
        ('Luces o extensión',          'Equipo Feria'),
        ('Datáfono',                   'Equipo Feria'),
        ('QR físico',                  'Equipo Feria'),
        ('Tijera',                     'Equipo Feria'),
        ('Lapicero',                   'Equipo Feria'),
        ('Banquito para los pies',     'Equipo Feria'),
        ('Pañitos para cliente',       'Consumible Feria'),
        ('Hoja de reporte',            'Consumible Feria'),
        ('Cinta doble faz',            'Consumible Feria'),
        ('Cinta pegante de embalar',   'Consumible Feria'),
        ('Bolsa de Empacar',           'Consumible Feria'),
    ]
    articulo_ids = {nombre: _asegurar_articulo(nombre, cat) for nombre, cat in articulos_nuevos}
    # Estos ya existían desde v002 (_mig_v002_articulos_bodega) — se reutilizan en vez de duplicarlos
    for nombre in ('Cepillo de Suelas', 'Cepillo de Tela', 'Bolsa de Kit'):
        fila = db.execute("SELECT id FROM articulos_bodega WHERE nombre=?", (nombre,)).fetchone()
        if fila:
            articulo_ids[nombre] = fila['id']

    # 3. Catálogo del checklist de montaje de feria
    prod = {r['nombre']: r['id'] for r in db.execute("SELECT id, nombre FROM productos").fetchall()}

    def _asegurar_checklist(nombre, tipo, producto_id, articulo_bodega_id, orden):
        existe = db.execute("SELECT id FROM checklist_items WHERE nombre=?", (nombre,)).fetchone()
        if not existe:
            db.execute("""
                INSERT INTO checklist_items (nombre, tipo, producto_id, articulo_bodega_id, orden)
                VALUES (?,?,?,?,?)
            """, (nombre, tipo, producto_id, articulo_bodega_id, orden))
            db.commit()

    checklist = [
        ('Producto de Suela',           'Producto',   prod.get('Suelas y Sintéticos'), None),
        ('Producto de Tela',            'Producto',   prod.get('Material Textil'), None),
        ('Producto de Gamuza',          'Producto',   prod.get('Gamuza'), None),
        ('Demo Suela',                  'Demo',       None, articulo_ids.get('Demo Suelas y Sintéticos')),
        ('Demo Tela',                   'Demo',       None, articulo_ids.get('Demo Material Textil')),
        ('Demo Gamuza',                 'Demo',       None, articulo_ids.get('Demo Gamuza')),
        ('Habladores',                  'Equipo',     None, articulo_ids.get('Habladores')),
        ('Cepillo suela',               'Equipo',     None, articulo_ids.get('Cepillo de Suelas')),
        ('Cepillo tela',                'Equipo',     None, articulo_ids.get('Cepillo de Tela')),
        ('Paños para limpieza y demo',  'Equipo',     None, articulo_ids.get('Paños para limpieza y demo')),
        ('Tazota para agua',            'Equipo',     None, articulo_ids.get('Tazota para agua')),
        ('Zapato para exhibición',      'Equipo',     None, articulo_ids.get('Zapato para exhibición')),
        ('Luces o extensión',           'Equipo',     None, articulo_ids.get('Luces o extensión')),
        ('Datáfono',                    'Equipo',     None, articulo_ids.get('Datáfono')),
        ('QR físico',                   'Equipo',     None, articulo_ids.get('QR físico')),
        ('Tijera',                      'Equipo',     None, articulo_ids.get('Tijera')),
        ('Lapicero',                    'Equipo',     None, articulo_ids.get('Lapicero')),
        ('Banquito para los pies',      'Equipo',     None, articulo_ids.get('Banquito para los pies')),
        ('Pañitos para cliente',        'Consumible', None, articulo_ids.get('Pañitos para cliente')),
        ('Hoja de reporte',             'Consumible', None, articulo_ids.get('Hoja de reporte')),
        ('Cinta doble faz',             'Consumible', None, articulo_ids.get('Cinta doble faz')),
        ('Cinta pegante de embalar',    'Consumible', None, articulo_ids.get('Cinta pegante de embalar')),
        ('Bolsa de Empacar',            'Consumible', None, articulo_ids.get('Bolsa de Empacar')),
        ('Bolsas Kits',                 'Consumible', None, articulo_ids.get('Bolsa de Kit')),
    ]
    for i, (nombre, tipo, prod_id, art_id) in enumerate(checklist):
        _asegurar_checklist(nombre, tipo, prod_id, art_id, i)


def _mig_v013_movimientos_empaque(db):
    """
    Kardex de empaques (la tabla movimientos_empaque la crea el schema). Además
    vuelve a clasificar los empaques creados después de v007 sin categoría: sin
    categoría nunca se descontaban al envasar ni al etiquetar.
    """
    db.execute("UPDATE tipos_empaque SET categoria='Etiqueta' WHERE categoria IS NULL AND nombre LIKE '%Etiqueta%'")
    db.execute("UPDATE tipos_empaque SET categoria='Envase' WHERE categoria IS NULL")
    db.commit()


def _mig_v014_flujo_simplificado(db):
    """
    Cierre de lotes (los litros sobrantes quedan como merma, el lote deja de
    ofrecerse para envasar) y avances parciales de etiquetado/almacenado por
    sesión (tabla envasado_avances, la crea el schema). Solo agrega columnas.
    """
    for tabla, col_name, col_def in [
        ("lotes_produccion",  "cerrado",          "INTEGER DEFAULT 0"),
        ("lotes_produccion",  "fecha_cierre",     "TEXT"),
        ("lotes_produccion",  "litros_merma",     "REAL"),
        ("lotes_produccion",  "motivo_cierre",    "TEXT"),
        ("lotes_produccion",  "cerrado_por",      "TEXT"),
        ("envasado_sesiones", "unidades_merma",   "INTEGER DEFAULT 0"),
    ]:
        try:
            db.execute(f"ALTER TABLE {tabla} ADD COLUMN {col_name} {col_def}")
            db.commit()
        except Exception:
            db.rollback()  # La columna ya existe — en PostgreSQL hay que limpiar la transacción abortada
    db.execute("UPDATE lotes_produccion SET cerrado=0 WHERE cerrado IS NULL")
    db.execute("UPDATE envasado_sesiones SET unidades_merma=0 WHERE unidades_merma IS NULL")
    db.commit()


def _mig_v015_vincular_gamuza(db):
    """
    Gamuza se envasa con la misma mezcla de Material Textil, en envase de 110 ml.
    Si Gamuza existía antes de v007, nunca quedó en el grupo de fórmula y no
    aparecía al envasar un lote de Material Textil. Vincula por nombre y crea
    sus empaques solo si faltan; no borra ni cambia stock de nada.
    """
    grupo = db.execute("SELECT id FROM formula_grupos WHERE nombre=?", ('Base Textil-Gamuza',)).fetchone()
    if not grupo:
        db.execute("INSERT INTO formula_grupos (nombre, descripcion) VALUES (?,?)",
            ('Base Textil-Gamuza',
             'Material Textil y Gamuza se mezclan con la misma materia prima; solo cambia el tamaño de envase.'))
        db.commit()
        grupo = db.execute("SELECT id FROM formula_grupos WHERE nombre=?", ('Base Textil-Gamuza',)).fetchone()
    grupo_id = grupo['id']

    productos = db.execute("SELECT id, nombre, tamano_envase_ml, formula_grupo_id FROM productos").fetchall()
    textiles = [p for p in productos if 'textil' in p['nombre'].lower()]
    gamuzas = [p for p in productos if 'gamuza' in p['nombre'].lower()]

    for p in textiles + gamuzas:
        if p['formula_grupo_id'] != grupo_id:
            print(f"[v015] {p['nombre']}: grupo de fórmula {p['formula_grupo_id']} -> {grupo_id}")
            db.execute("UPDATE productos SET formula_grupo_id=? WHERE id=?", (grupo_id, p['id']))

    # Empaques de Gamuza/Velvet Clean sin producto (ej. la tapa spray): nunca se descontaban
    if gamuzas:
        for e in db.execute("SELECT id, nombre FROM tipos_empaque WHERE producto_id IS NULL").fetchall():
            n = (e['nombre'] or '').lower()
            if 'gamuza' in n or 'velvet' in n:
                print(f"[v015] {e['nombre']}: asociado a {gamuzas[0]['nombre']}")
                db.execute("UPDATE tipos_empaque SET producto_id=? WHERE id=?", (gamuzas[0]['id'], e['id']))

    for g in gamuzas:
        if g['tamano_envase_ml'] != 110:
            print(f"[v015] {g['nombre']}: envase {g['tamano_envase_ml']} ml -> 110 ml")
            db.execute("UPDATE productos SET tamano_envase_ml=110 WHERE id=?", (g['id'],))
        for categoria, nombre in (('Envase', 'Envase 110ml (Gamuza)'), ('Etiqueta', 'Etiqueta Gamuza')):
            existe = db.execute(
                "SELECT id FROM tipos_empaque WHERE producto_id=? AND categoria=?", (g['id'], categoria)
            ).fetchone()
            if not existe:
                print(f"[v015] creando empaque faltante: {nombre}")
                db.execute(
                    "INSERT INTO tipos_empaque (nombre, producto_id, stock_actual, stock_minimo, categoria) VALUES (?,?,?,?,?)",
                    (nombre, g['id'], 0, 300, categoria))
    db.commit()


def _mig_v016_conciliacion(db):
    """
    Conciliación de inventario: la tabla movimientos_mp (kardex de ajustes y conteos
    de materia prima) la crea el schema. Aquí solo se agrega la fecha a cada consumo
    de empaque: las etiquetas se descuentan el día del avance, no el día del envasado.
    Los consumos anteriores quedan con la fecha de su sesión.
    """
    try:
        db.execute("ALTER TABLE envasado_consumo_empaque ADD COLUMN fecha TEXT")
        db.commit()
    except Exception:
        db.rollback()  # La columna ya existe — en PostgreSQL hay que limpiar la transacción abortada


def _mig_v017_desactivar_duplicados_gamuza(db):
    """
    En producción v013 falló (LIKE '%...%' sin escapar en PostgreSQL), así que v015 no vio
    los empaques reales de Gamuza con categoría y creó 'Envase 110ml (Gamuza)' y
    'Etiqueta Gamuza' vacíos. Si existen, están en 0, nunca se usaron y el producto ya
    tiene otro empaque de esa categoría, se marcan 'Otro' para que no se descuenten.
    No se borra nada.
    """
    for nombre, categoria in (('Envase 110ml (Gamuza)', 'Envase'), ('Etiqueta Gamuza', 'Etiqueta')):
        for e in db.execute(
            "SELECT id, producto_id, stock_actual FROM tipos_empaque WHERE nombre=? AND categoria=?", (nombre, categoria)
        ).fetchall():
            if e['producto_id'] is None or (e['stock_actual'] or 0) != 0:
                continue
            usado = sum(db.execute(f"SELECT COUNT(*) as n FROM {t} WHERE tipo_empaque_id=?", (e['id'],)).fetchone()['n']
                        for t in ('compras_empaque', 'envasado_consumo_empaque', 'lote_consumo_empaque', 'movimientos_empaque'))
            otro = db.execute(
                "SELECT COUNT(*) as n FROM tipos_empaque WHERE producto_id=? AND categoria=? AND id != ?",
                (e['producto_id'], categoria, e['id'])
            ).fetchone()['n']
            if usado == 0 and otro > 0:
                print(f"[v017] {nombre} (#{e['id']}) duplicado vacío -> categoría 'Otro'")
                db.execute("UPDATE tipos_empaque SET categoria='Otro' WHERE id=?", (e['id'],))
    db.commit()


TABLAS_CON_EMPAQUE = ('compras_empaque', 'envasado_consumo_empaque', 'lote_consumo_empaque', 'movimientos_empaque')

def _mig_v018_unificar_empaques_gamuza(db):
    """
    En producción Gamuza quedó con 'Etiqueta Gamuza ' repetida 3 veces y con los dos
    empaques vacíos que creó v015 ('Envase 110ml (Gamuza)', 'Etiqueta Gamuza').
    Cada duplicado se une al empaque principal (el que tiene categoría real y más
    stock): su historial (compras, consumos, kardex) pasa al principal y su stock se
    le suma con un movimiento 'Ajuste' en el kardex. Solo entonces se elimina la fila
    duplicada, que ya no tiene nada. No se pierde ningún registro.
    """
    def clave(nombre):
        return ' '.join((nombre or '').lower().split())

    creados_por_v015 = {'envase 110ml (gamuza)': 'Envase', 'etiqueta gamuza': 'Etiqueta'}
    hoy = datetime.now().strftime('%Y-%m-%d')

    for p in db.execute("SELECT id, nombre FROM productos").fetchall():
        n = (p['nombre'] or '').lower()
        if 'gamuza' not in n and 'velvet' not in n:
            continue
        empaques = db.execute(
            "SELECT id, nombre, categoria, stock_actual FROM tipos_empaque WHERE producto_id=? ORDER BY id",
            (p['id'],)).fetchall()

        # Agrupar por nombre normalizado; los vacíos de v015 se agrupan con el empaque real de su categoría
        grupos = {}
        for e in empaques:
            k = clave(e['nombre'])
            if k in creados_por_v015 and (e['categoria'] or 'Otro') == 'Otro':
                cat = creados_por_v015[k]
                reales = [x for x in empaques if x['categoria'] == cat and x['id'] != e['id']]
                if reales:
                    k = clave(max(reales, key=lambda x: ((x['stock_actual'] or 0), -x['id']))['nombre'])
            grupos.setdefault(k, []).append(e)

        for miembros in grupos.values():
            if len(miembros) < 2:
                continue
            principal = max(miembros, key=lambda x: ((x['categoria'] or 'Otro') != 'Otro',
                                                       (x['stock_actual'] or 0), -x['id']))
            for d in miembros:
                if d['id'] == principal['id']:
                    continue
                # Un conteo físico del duplicado no debe pasar a ser el conteo base del principal
                db.execute("""
                    UPDATE movimientos_empaque SET motivo = motivo || ' (empaque unificado)'
                    WHERE tipo_empaque_id=? AND tipo='Ajuste' AND motivo IN ('Conteo físico', 'Conciliación')
                """, (d['id'],))
                historial = sum(db.execute(f"SELECT COUNT(*) as n FROM {t} WHERE tipo_empaque_id=?",
                                           (d['id'],)).fetchone()['n'] for t in TABLAS_CON_EMPAQUE)
                for t in TABLAS_CON_EMPAQUE:
                    db.execute(f"UPDATE {t} SET tipo_empaque_id=? WHERE tipo_empaque_id=?", (principal['id'], d['id']))
                stock_dup = d['stock_actual'] or 0
                if stock_dup:
                    db.execute("UPDATE tipos_empaque SET stock_actual = stock_actual + ? WHERE id=?",
                               (stock_dup, principal['id']))
                actual = db.execute("SELECT stock_actual FROM tipos_empaque WHERE id=?",
                                    (principal['id'],)).fetchone()['stock_actual']
                if stock_dup or historial:
                    db.execute("""
                        INSERT INTO movimientos_empaque
                        (tipo_empaque_id, tipo, cantidad, stock_resultante, fecha, motivo, referencia, responsable, observaciones)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, (principal['id'], 'Ajuste', stock_dup, actual, hoy, 'Unificación de duplicado',
                          f'#{d["id"]}', 'sistema',
                          f'Se unió "{d["nombre"]}" (#{d["id"]}, categoría {d["categoria"] or "-"}, stock {stock_dup}) '
                          f'a "{principal["nombre"]}"; su historial quedó en este empaque.'))
                db.execute("DELETE FROM tipos_empaque WHERE id=?", (d['id'],))
                print(f'[v018] "{d["nombre"]}" (#{d["id"]}, stock {stock_dup}) unido a '
                      f'"{principal["nombre"]}" (#{principal["id"]}) -> stock {actual}')
    db.commit()


def _mig_v019_litros_lote_icon_white(db):
    """
    En producción Icon White quedó con 'Litros por lote' = 1, pero su fórmula suma 5 L
    (4395 ml de agua + 500 ml de peróxido + aditivos): al mezclar 1 L se descontaba la
    materia prima de 5 L. Solo corrige si se da exactamente ese caso (lote declarado de
    menos de 4 L y fórmula entre 4,5 y 5,5 L); no toca lotes ya registrados.
    """
    a_ml = {'kg': 1000.0, 'g': 1.0, 'l': 1000.0, 'ml': 1.0}
    for p in db.execute("SELECT id, nombre, litros_por_lote FROM productos").fetchall():
        if 'icon' not in (p['nombre'] or '').lower():
            continue
        total_ml = sum((i['cantidad'] or 0) * a_ml[(i['unidad'] or '').strip().lower()]
                       for i in db.execute("SELECT cantidad, unidad FROM formula_ingredientes WHERE producto_id=?",
                                           (p['id'],)).fetchall()
                       if (i['unidad'] or '').strip().lower() in a_ml)
        if (p['litros_por_lote'] or 0) < 4 and 4500 <= total_ml <= 5500:
            print(f"[v019] {p['nombre']}: litros por lote {p['litros_por_lote']} -> 5 (la fórmula suma {total_ml / 1000:.3f} L)")
            db.execute("UPDATE productos SET litros_por_lote=5 WHERE id=?", (p['id'],))
    db.commit()


MIGRACIONES = [
    ('v001_datos_iniciales',  _mig_v001_datos_iniciales),
    ('v002_articulos_bodega', _mig_v002_articulos_bodega),
    ('v003_usuarios',         _mig_v003_usuarios),
    ('v004_restore_backup_20260504', _mig_v004_restore_backup_20260504),
    ('v005_fases_produccion', _mig_v005_fases_produccion),
    ('v006_restore_backup_20260531', _mig_v006_restore_backup_20260531),
    ('v007_grupos_y_envasado', _mig_v007_grupos_y_envasado),
    ('v008_ajuste_manual_lote', _mig_v008_ajuste_manual_lote),
    ('v009_eventos_ferias', _mig_v009_eventos_ferias),
    ('v013_movimientos_empaque', _mig_v013_movimientos_empaque),
    ('v014_flujo_simplificado', _mig_v014_flujo_simplificado),
    ('v015_vincular_gamuza', _mig_v015_vincular_gamuza),
    ('v016_conciliacion', _mig_v016_conciliacion),
    ('v017_desactivar_duplicados_gamuza', _mig_v017_desactivar_duplicados_gamuza),
    ('v018_unificar_empaques_gamuza', _mig_v018_unificar_empaques_gamuza),
    ('v019_litros_lote_icon_white', _mig_v019_litros_lote_icon_white),
]

# ─── Guardia de datos (corre en CADA arranque) ────────────────────────────────

def _guardia_de_datos(db):
    """
    Se ejecuta en CADA inicio del servidor.
    Ya NO restaura el backup del 2026-05-04: esa restauración pisaba con valores
    fijos el stock de materias primas, empaques y bodega en cada reinicio (Render
    reinicia el servicio con frecuencia) si la compra FAC-UNIQ-001 había sido
    editada o borrada, y así se perdían todas las entradas, salidas y consumos.
    """
    try:
        # Siempre garantizar que los operarios existen (son críticos para el sistema)
        for cedula, nombre, cargo in [
            ('1045771471', 'YOSETH PORTA',  'Jefe de Producción'),
            ('1043443183', 'KEINER GARCIA', 'Operario'),
        ]:
            existe = db.execute(
                "SELECT id FROM operarios WHERE cedula=?", (cedula,)
            ).fetchone()
            if not existe:
                db.execute(
                    "INSERT OR IGNORE INTO operarios (nombre, cedula, cargo, activo) VALUES (?,?,?,?)",
                    (nombre, cedula, cargo, 1)
                )
                db.commit()
                print(f"[GUARDIA] Operario restaurado: {nombre}")

        # Garantizar usuario admin si fue eliminado
        try:
            admin = db.execute(
                "SELECT id FROM usuarios WHERE username='admin'"
            ).fetchone()
            if not admin:
                from werkzeug.security import generate_password_hash
                db.execute(
                    "INSERT OR IGNORE INTO usuarios (username, password_hash, nombre, rol) VALUES (?,?,?,?)",
                    ('admin', generate_password_hash('EasyClean2025!'), 'Administrador', 'admin')
                )
                db.commit()
                print("[GUARDIA] Usuario admin restaurado.")
        except Exception:
            pass

    except Exception as e:
        print(f"[GUARDIA] Error en guardia de datos: {e}")


# ─── Inicialización ───────────────────────────────────────────────────────────

def init_db():
    db = get_db()

    # 1. Crear / actualizar tablas (siempre seguro con IF NOT EXISTS)
    schema = SCHEMA_PG if USE_PG else SCHEMA_SQLITE
    for stmt in schema.split(';'):
        stmt = stmt.strip()
        if stmt:
            try:
                db.execute(stmt)
            except Exception as e:
                print(f'Schema warning: {e}')
    db.commit()

    # 2. Ejecutar solo las migraciones que aún no se han aplicado
    for nombre, fn in MIGRACIONES:
        if not _has_migration(db, nombre):
            try:
                fn(db)
                _record_migration(db, nombre)
                db.commit()
                print(f'Migración aplicada: {nombre}')
            except Exception as e:
                print(f'Error en migración {nombre}: {e}')

    # 3. Guardia de datos: corre en cada arranque, restaura si detecta pérdida
    _guardia_de_datos(db)

    db.close()
    print("Base de datos inicializada correctamente.")

if __name__ == '__main__':
    init_db()
