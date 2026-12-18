from fastapi import FastAPI, HTTPException, UploadFile, File, Request
from fastapi.responses import HTMLResponse, StreamingResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional, List, Dict
import json, os, io, base64, secrets, hashlib
from datetime import datetime
import psycopg2
from psycopg2.extras import RealDictCursor

app = FastAPI(title="LUQROSS | RRHH")

for d in ["static", "static/fotos", "static/incidencias"]:
    os.makedirs(d, exist_ok=True)

app.mount("/static", StaticFiles(directory="static"), name="static")

# ── Acceso con usuario/contraseña ───────────────────────────────────────────
# Configúralos en Railway → Variables (APP_USER / APP_PASSWORD). Sirven como
# cuenta de emergencia (administrador) por si la tabla de usuarios aún no
# existe o la base de datos falla — cámbialos en cuanto puedas, cualquiera
# que sepa esto puede entrar a ver los datos del equipo. Las cuentas de uso
# diario (Diego, Víctor, Sebastián, Nalleli, etc.) se administran desde el
# apartado CONFIGURACIÓN → Usuarios, dentro de la app.
APP_USER     = os.environ.get("APP_USER", "luqross")
APP_PASSWORD = os.environ.get("APP_PASSWORD", "almacen2026")

def hash_password(password, salt=None):
    """Hash con sal (sha256) de una contraseña. Si no se da 'salt' se genera
    uno nuevo al azar (para crear/cambiar contraseña); si se da, se usa para
    verificar un login contra el hash ya guardado."""
    salt = salt or secrets.token_hex(16)
    h = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return h, salt

def verificar_password(password, password_hash, salt):
    if not password_hash or not salt:
        return False
    h, _ = hash_password(password, salt)
    return secrets.compare_digest(h, password_hash)

def buscar_usuario_login(usuario):
    try:
        rows = db_fetch("SELECT * FROM usuarios WHERE usuario=%s AND activo=TRUE", (usuario,))
        return rows[0] if rows else None
    except Exception:
        return None

def usuario_actual(request: Request):
    """Datos del usuario con sesión activa (puestos por middleware), con un
    valor por defecto de administrador total por si algún endpoint se llama
    sin pasar por el middleware (por ejemplo, en pruebas)."""
    return getattr(request.state, "usuario", None) or {
        "id": None, "nombre": "Administrador", "usuario": APP_USER,
        "rol": "admin", "es_admin": True, "puestos_equipo": [],
    }

def requerir_admin(request: Request):
    u = usuario_actual(request)
    if not u.get("es_admin"):
        raise HTTPException(403, "Solo un administrador puede hacer esto.")
    return u

def filtrar_por_equipo(usuario_act, colaboradores):
    """Admin ve a todos. Un usuario de tipo 'equipo' solo ve a los
    colaboradores cuyo puesto esté entre los que tiene a su cargo."""
    if usuario_act.get("es_admin"):
        return colaboradores
    puestos_cargo = set(usuario_act.get("puestos_equipo") or [])
    if not puestos_cargo:
        return []
    return [c for c in colaboradores if set(c.get("puestos") or []) & puestos_cargo]

@app.middleware("http")
async def proteger_con_login(request: Request, call_next):
    no_autorizado = Response(
        status_code=401,
        headers={"WWW-Authenticate": 'Basic realm="LUQROSS Automotriz"'},
    )
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return no_autorizado
    try:
        usuario, _, clave = base64.b64decode(auth[6:]).decode("utf-8").partition(":")
    except Exception:
        return no_autorizado

    u = buscar_usuario_login(usuario)
    if u and verificar_password(clave, u.get("password_hash"), u.get("password_salt")):
        puestos_equipo = u.get("puestos_equipo")
        if isinstance(puestos_equipo, str):
            puestos_equipo = parse_lista_json(puestos_equipo)
        request.state.usuario = {
            "id": u.get("id"), "nombre": u.get("nombre") or u.get("usuario"),
            "usuario": u.get("usuario"), "rol": u.get("rol"),
            "es_admin": u.get("rol") == "admin",
            "puestos_equipo": puestos_equipo or [],
        }
        return await call_next(request)

    # Cuenta de emergencia (variables de entorno): solo entra si coincide
    # exactamente con APP_USER/APP_PASSWORD — nunca sustituye a un usuario
    # de la tabla cuya contraseña simplemente no coincidió.
    if secrets.compare_digest(usuario, APP_USER) and secrets.compare_digest(clave, APP_PASSWORD):
        request.state.usuario = {
            "id": None, "nombre": "Administrador", "usuario": APP_USER,
            "rol": "admin", "es_admin": True, "puestos_equipo": [],
        }
        return await call_next(request)

    return no_autorizado

FONT_FILE  = "Strasua.ttf"
LOGO_FILE  = "logo.png"
ICONO_FILE = "icono_evaluacion.png"

ESCALA = {0:"Crítico",1:"Insuficiente",2:"Necesita mejora",3:"En observación",4:"Satisfactorio",5:"Excelente"}
TIPOS_INC = ["Falta","Retardo","Permiso","Accidente","Conducta","Material Sucio","Material Incompleto","Mal Etiquetado","Otro"]
TIPOS_PUESTO = ["Coordinación de Logística y Almacén","Auxiliar de almacén y logística",
                "Supervisor de Piso","Analista de almacén y operaciones",
                "Chófer Almacenista A","Chófer Almacenista B",
                "Auxiliar de Almacén A","Auxiliar de Almacén B","Otro"]

# Ícono de marca (círculo negro + glifo azul + acentos amarillo/rojo, estilo
# del logo de Luqross) para cada tipo de puesto. Si el archivo no existe no
# se rompe nada — simplemente no se muestra ícono para ese puesto.
PUESTO_ICONOS = {
    "Coordinación de Logística y Almacén": "coordinacion.png",
    "Auxiliar de almacén y logística": "auxiliar_logistica.png",
    "Supervisor de Piso": "supervisor.png",
    "Analista de almacén y operaciones": "analista.png",
    "Chófer Almacenista A": "chofer_a.png",
    "Chófer Almacenista B": "chofer_b.png",
    "Auxiliar de Almacén A": "auxiliar_a.png",
    "Auxiliar de Almacén B": "auxiliar_b.png",
    "Otro": "otro.png",
}

def icono_puesto_html(puesto, size=16):
    archivo = PUESTO_ICONOS.get(puesto)
    if not archivo or not os.path.exists(f"static/puestos/{archivo}"):
        return ""
    return f'<img src="/static/puestos/{archivo}" alt="" title="{puesto}" class="inline-block rounded-full shrink-0" style="width:{size}px;height:{size}px;">'

def iconos_puestos_html(puestos, size=16):
    return "".join(icono_puesto_html(p, size) for p in (puestos or []))

# Actividades sugeridas por puesto, tomadas de las Descripciones de Puesto (DP)
# oficiales de Grupo Luqross (sección "3.1 Actividades" de cada DP). Sirven como
# punto de partida al dar de alta/editar a un colaborador — el usuario puede
# agregarlas con un botón y seguir editando libremente; no se borra nada solo.
PUESTO_ACTIVIDADES_SUGERIDAS = {
    "Coordinación de Logística y Almacén": [
        "Supervisión de la operación diaria del almacén",
        "Planeación y validación de rutas diarias",
        "Supervisión de embalaje y etiquetado de pedidos",
        "Verificación de validaciones para salida de material",
        "Coordinación y validación de conteos de inventario",
        "Supervisión del estado físico y mecánico de unidades",
        "Monitoreo de unidades en ruta",
        "Elaboración de reportes de rendimiento del almacén",
        "Actualización de documentación del área",
        "Supervisión de limpieza, orden y seguridad",
    ],
    "Auxiliar de almacén y logística": [
        "Control de inventario en el ERP (entradas, salidas, ajustes, traspasos)",
        "Gestión de órdenes de compra y alta de productos en el ERP",
        "Conteos cíclicos y conciliación de inventarios",
        "Supervisión del almacenamiento y rotación de inventarios",
        "Validación de pedidos y organización de rutas de entrega",
        "Monitoreo de indicadores de desempeño del área",
        "Registro y seguimiento de incidencias, garantías y devoluciones",
        "Elaboración de reportes de inventario y control documental",
        "Coordinación y evaluación del personal a cargo",
    ],
    "Supervisor de Piso": [
        "Supervisión y asignación de actividades diarias del personal",
        "Captura y validación de rutas y pedidos en el sistema",
        "Control de calidad en recepción, almacenamiento y despacho",
        "Orden, acomodo y control del almacén bajo metodología PEPS",
        "Conteos cíclicos e inventarios, y control de material obsoleto o dañado",
        "Coordinación de embarques y asignación de unidades de transporte",
        "Reportes de desempeño operativo y seguimiento de mejora continua",
        "Inspección de infraestructura, equipos y seguridad del personal",
        "Evaluación del desempeño del personal de almacén",
    ],
    "Analista de almacén y operaciones": [
        "Control de entrada y resguardo de insumos",
        "Entrega de insumos al personal operativo",
        "Actualización de registros e inventarios de insumos",
        "Solicitud oportuna de reabastecimiento de insumos",
        "Apoyo en la validación de pedidos",
        "Registro y seguimiento de incidencias",
        "Organización y resguardo de documentación del área",
        "Apoyo en actividades administrativas",
        "Procesamiento de compras operativas y de almacén",
    ],
    "Chófer Almacenista A": [
        "Carga y descarga de mercancía",
        "Conducción de unidad de carga pesada en ruta",
        "Entrega puntual de pedidos",
        "Verificación de documentación de entrega y firmas de conformidad",
        "Operación del montacargas",
        "Revisión del estado de la unidad y el montacargas, y reporte de incidencias",
        "Limpieza y resguardo del vehículo y el montacargas",
        "Cumplimiento de normas de seguridad vial e industrial",
    ],
    "Chófer Almacenista B": [
        "Carga y descarga de mercancía",
        "Conducción de unidad de carga ligera o mediana en ruta",
        "Entrega de pedidos con verificación de documentación",
        "Recabar firmas de conformidad y entrega de documentación",
        "Revisión del estado físico de la unidad",
        "Reporte de incidencias de mercancía, unidad o documentación",
        "Apoyo en estiba y resguardo de mercancía",
        "Orden y limpieza del área de carga y la unidad",
        "Cumplimiento de normas de seguridad vial e industrial",
    ],
    "Auxiliar de Almacén A": [
        "Carga, descarga y estiba segura de mercancía",
        "Operación del montacargas para mover mercancía y tarimas",
        "Acomodo de tarimas en las áreas asignadas",
        "Verificación de condiciones de la mercancía al recibir/entregar",
        "Colaboración en embalaje y preparación de pedidos",
        "Limpieza y orden de las áreas de trabajo y almacenamiento",
        "Reporte de incidencias en mercancía",
        "Uso del equipo de protección personal y normas de seguridad",
    ],
    "Auxiliar de Almacén B": [
        "Carga, descarga y traslado de materiales",
        "Recepción de mercancía (cantidades y condiciones)",
        "Etiquetado correcto de productos",
        "Acomodo de tarimas con material",
        "Armado de pedidos conforme a la demanda",
        "Orden y limpieza del área de trabajo",
        "Reporte de incidencias o irregularidades",
        "Uso del equipo de protección personal y los insumos del almacén",
    ],
}
ACTIVIDADES_HORAS = ["Hora de Conocimiento de Ruta","Hora de Entrega de Etiquetas",
                     "Hora de Término de Preparación","Hora de Entrega de Papeles",
                     "Hora de Salida","Hora de Llegada (Comida)"]
META_LOCAL = 180
META_PAQ   = 300
# Puntos porcentuales que se restan del promedio global de un colaborador por
# cada incidencia registrada en el mes que se está viendo/exportando.
PENALIZACION_POR_INCIDENCIA_PCT = 0.5

# ── Pesos por actividad (jerarquía de importancia) ────────────────────────
# Cada puesto tiene su propia tabla de pesos (en puntos porcentuales, no
# tienen que sumar exactamente 100 — se normalizan automáticamente al
# calcular). Un puesto que no aparece aquí (o una actividad personalizada que
# no está en la tabla de su puesto) se reparte con el mismo peso que el
# promedio de las demás actividades de ese puesto, para no romper el cálculo.
PESOS_ACTIVIDADES = {
    "Auxiliar de almacén y logística": {
        "Control de inventario en el ERP (entradas, salidas, ajustes, traspasos)": 20,
        "Gestión de órdenes de compra y alta de productos en el ERP": 12,
        "Conteos cíclicos y conciliación de inventarios": 9,
        "Supervisión del almacenamiento y rotación de inventarios": 8.7,
        "Validación de pedidos y organización de rutas de entrega": 8.7,
        "Monitoreo de indicadores de desempeño del área": 8.7,
        "Registro y seguimiento de incidencias, garantías y devoluciones": 3,
        "Elaboración de reportes de inventario y control documental": 14,
        "Coordinación y evaluación del personal a cargo": 16,
    },
    "Supervisor de Piso": {
        "Supervisión y asignación de actividades diarias del personal": 20,
        "Captura y validación de rutas y pedidos en el sistema": 14,
        "Control de calidad en recepción, almacenamiento y despacho": 12.5,
        "Orden, acomodo y control del almacén bajo metodología PEPS": 12.5,
        "Conteos cíclicos e inventarios, y control de material obsoleto o dañado": 7.25,
        "Coordinación de embarques y asignación de unidades de transporte": 7.25,
        "Reportes de desempeño operativo y seguimiento de mejora continua": 12,
        "Inspección de infraestructura, equipos y seguridad del personal": 7.25,
        "Evaluación del desempeño del personal de almacén": 7.25,
    },
    "Analista de almacén y operaciones": {
        "Control de entrada y resguardo de insumos": 11.67,
        "Entrega de insumos al personal operativo": 24,
        "Actualización de registros e inventarios de insumos": 11.67,
        "Solicitud oportuna de reabastecimiento de insumos": 11.67,
        "Apoyo en la validación de pedidos": 11.67,
        "Registro y seguimiento de incidencias": 11.67,
        "Organización y resguardo de documentación del área": 11.67,
        "Apoyo en actividades administrativas": 3,
        "Procesamiento de compras operativas y de almacén": 3,
    },
    "Chófer Almacenista A": {
        "Carga y descarga de mercancía": 9,
        "Conducción de unidad de carga pesada en ruta": 18,
        "Entrega puntual de pedidos": 22,
        "Verificación de documentación de entrega y firmas de conformidad": 9,
        "Operación del montacargas": 9,
        "Revisión del estado de la unidad y el montacargas, y reporte de incidencias": 9,
        "Limpieza y resguardo del vehículo y el montacargas": 9,
        "Cumplimiento de normas de seguridad vial e industrial": 15,
    },
    "Chófer Almacenista B": {
        "Carga y descarga de mercancía": 7.5,
        "Conducción de unidad de carga ligera o mediana en ruta": 18,
        "Entrega de pedidos con verificación de documentación": 22,
        "Recabar firmas de conformidad y entrega de documentación": 7.5,
        "Revisión del estado físico de la unidad": 7.5,
        "Reporte de incidencias de mercancía, unidad o documentación": 7.5,
        "Apoyo en estiba y resguardo de mercancía": 7.5,
        "Orden y limpieza del área de carga y la unidad": 7.5,
        "Cumplimiento de normas de seguridad vial e industrial": 15,
    },
    "Auxiliar de Almacén A": {
        "Carga, descarga y estiba segura de mercancía": 8.6,
        "Operación del montacargas para mover mercancía y tarimas": 8.6,
        "Acomodo de tarimas en las áreas asignadas": 8.6,
        "Verificación de condiciones de la mercancía al recibir/entregar": 8.6,
        "Colaboración en embalaje y preparación de pedidos": 24,
        "Limpieza y orden de las áreas de trabajo y almacenamiento": 18,
        "Reporte de incidencias en mercancía": 8.6,
        "Uso del equipo de protección personal y normas de seguridad": 15,
    },
    "Auxiliar de Almacén B": {
        "Carga, descarga y traslado de materiales": 9,
        "Recepción de mercancía (cantidades y condiciones)": 9,
        "Etiquetado correcto de productos": 20,
        "Acomodo de tarimas con material": 9,
        "Armado de pedidos conforme a la demanda": 20,
        "Orden y limpieza del área de trabajo": 9,
        "Reporte de incidencias o irregularidades": 9,
        "Uso del equipo de protección personal y los insumos del almacén": 15,
    },
}

def promedio_ponderado(valores: dict, puesto: str) -> float:
    """Promedio ponderado de {actividad: valor} según PESOS_ACTIVIDADES[puesto].
    Si el puesto no tiene tabla de pesos, o una actividad puntual no está en
    la tabla (ej. actividad personalizada agregada a mano), se le da un peso
    neutro (el promedio de los pesos definidos de ese puesto, o 1 si no hay
    tabla), de forma que el cálculo nunca se rompe ni ignora datos."""
    if not valores:
        return 0.0
    pesos_puesto = PESOS_ACTIVIDADES.get(puesto, {})
    pesos_upper = {k.upper(): v for k, v in pesos_puesto.items()}
    peso_defecto = (sum(pesos_puesto.values())/len(pesos_puesto)) if pesos_puesto else 1
    total = 0.0
    total_peso = 0.0
    for act, val in valores.items():
        p = pesos_upper.get(str(act).upper(), peso_defecto)
        total += val * p
        total_peso += p
    return (total/total_peso) if total_peso else 0.0

# ── Evaluación del Supervisor de Piso: también depende del equipo a cargo ──
# El Supervisor de Piso responde por el desempeño de choferes y auxiliares,
# así que a su promedio final se le resta un % del "hueco" (100% - promedio)
# del equipo que supervisa.
PUESTOS_EQUIPO_SUPERVISOR = ["Chófer Almacenista A", "Chófer Almacenista B",
                             "Auxiliar de Almacén A", "Auxiliar de Almacén B"]
PENALIZACION_EQUIPO_SUPERVISOR_PCT = 0.05  # 5% del hueco del equipo a cargo

# ── Checklists digitales (formatos oficiales F-CLA-xxx) ────────────────────
# Cada formato define cómo se dibuja el formulario (móvil, pensado para
# llenarse parado en el almacén) y cómo se genera el PDF que se descarga
# para enviarlo por correo — igual que ya se hace a mano con el F-CLA-021.
# "tipo":
#   checklist2  → dos opciones por renglón (ej. SE REALIZÓ / NO SE REALIZÓ)
#   checklist4  → cuatro opciones por renglón (SI / NO / N/A / OTRO)
#   tabla       → encabezado + filas que se van agregando (número de parte, cantidad, etc.)
#   conteo      → encabezado + grupos de conteos numéricos + notas
CHECKLISTS_SCHEMA = {
    "F-CLA-001": {
        "nombre": "Check List Unidades (recepción y entrega vehicular)",
        "tipo": "checklist4",
        "opciones": ["SI", "NO", "N/A", "OTRO"],
        "header": [
            {"key": "unidad", "label": "Unidad", "tipo": "texto", "mayusculas": True},
            {"key": "marca", "label": "Marca", "tipo": "texto"},
            {"key": "modelo", "label": "Modelo", "tipo": "texto"},
            {"key": "odometro", "label": "Odómetro", "tipo": "texto"},
        ],
        "secciones": [
            {"titulo": "MOTOR", "items": ["Nivel aceite", "Nivel anticongelante", "Filtro aceite", "Filtro aire", "Filtro gasolina", "Nivel líquido de freno"]},
            {"titulo": "ACCESORIOS", "items": ["Gato", "Extintor", "Llave de tuercas", "Triángulo", "Chaleco reflejante", "Casco"]},
            {"titulo": "INTERIOR", "items": ["Aire acondicionado", "Radio", "Bocinas", "Cinturones de seguridad", "Tapetes", "Asientos"]},
            {"titulo": "LUCES", "items": ["Bajas", "Altas", "Neblineros", "Luz freno", "Luz reversa", "Direccionales", "Intermitentes"]},
            {"titulo": "LLANTAS", "items": ["Llanta 1", "Llanta 2", "Llanta 3", "Llanta 4", "Llanta refacción", "Rines"]},
            {"titulo": "EXTERIOR", "items": ["Parabrisas", "Antena de radio", "Limpiaparabrisas", "Espejos laterales", "Placa delantera", "Placa trasera", "Tapón de gasolina"]},
        ],
        "version": "0",
        "fecha_emision": "13/08/2025",
        "fecha_revision": "25/08/2025",
        "firma": "Firma de quien recibe/entrega la unidad",
    },
    "F-CLA-007": {
        # Versión ampliada del F-CLA-007 original: se le metió la Seguridad
        # que iba a ser el F-CLA-020 (ya recortada de montacargas/carga
        # vigente) para no lanzar un formato nuevo — nada más se actualizó
        # este. Pausas Activas se quitó por completo (ya no se lleva en este
        # formato). Se llena una sola vez a la semana, el viernes. El título
        # "Pasillos y Áreas de Tránsito" de la sección de racks venía
        # repetido por error en el Excel original; aquí ya dice "Racks y
        # Estanterías".
        "nombre": "Bitácora Semanal de Limpieza y Seguridad (solo viernes)",
        "tipo": "checklist2",
        "opciones": ["SE REALIZÓ", "NO SE REALIZÓ"],
        "header": [
            {"key": "fecha", "label": "Fecha (viernes)", "tipo": "fecha"},
        ],
        "secciones": [
            {"titulo": "SEGURIDAD", "items": [
                "Personal con EPP completo: chaleco, guantes y calzado de seguridad.",
                "Estación de Equipo de Protección Personal (EPP) limpia y organizada.",
                "Montacargas operado únicamente por personal con licencia.",
                "Extintores y gabinetes en su lugar, despejados y accesibles.",
                "Botiquín completo y accesible.",
                "Pasos peatonales y salidas de emergencia libres.",
                "Señalización visible y en buen estado.",
                "Tarimas estibadas a la altura permitida (F-CLA-014).",
                "Área de baterías sin derrames, fugas ni cables expuestos.",
            ]},
            {"titulo": "PASILLOS Y ÁREAS DE TRÁNSITO", "items": [
                "Barrido y/o aspirado de pasillos (sin obstrucciones).",
                "Despeje de zonas amarillas (seguridad) y vías de acceso/evacuación.",
                "Eliminación de residuos (cajas vacías, flejes, plásticos) en el suelo.",
            ]},
            {"titulo": "RACKS Y ESTANTERÍAS", "items": [
                "Limpieza de polvo en la estructura de los racks y estanterías.",
                "Material acomodado y sin sobresalir de los límites de los racks.",
                "Revisión y corrección de etiquetas de identificación de ubicación.",
            ]},
            {"titulo": "TARIMAS Y MATERIAL EN STOCK", "items": [
                "Tarimas organizadas y alineadas, sin obstruir pasillos.",
                "Tarimas emplayadas y/o tapadas para evitar polvo.",
                "Materiales sin contacto directo con el suelo (uso obligatorio de tarimas).",
            ]},
            {"titulo": "ÁREA DE RECIBO Y EMBARQUE", "items": [
                "Limpieza de la zona de recibo (libre de escombros y embalaje sobrante).",
                "Herramientas (patines, montacargas, rampas) estacionadas y en orden.",
                "Contenedores de basura vacíos y tapas cerradas.",
            ]},
            {"titulo": "ÁREA DE SOBREINVENTARIO/ACOMODO TEMPORAL", "items": [
                "Material temporalmente acomodado con medidas de seguridad (sin riesgo de caída).",
            ]},
            {"titulo": "REVISIÓN FINAL", "items": [
                "El almacén quedó en condiciones óptimas para el inicio del siguiente turno.",
            ]},
        ],
        "version": "1",
        "fecha_emision": "20/10/2025",
        "fecha_revision": "22/10/2025",
        "obs_label": "INF",
        "firmas": ["Supervisor de Piso", "Coordinación de Logística y Almacén"],
    },
    "F-CLA-009": {
        "nombre": "Salida de Material — Centro de Carga",
        "tipo": "tabla",
        "header": [{"key": "fecha", "label": "Fecha", "tipo": "fecha"}],
        "columnas": [
            {"key": "numero_parte", "label": "Número de parte", "tipo": "texto"},
            {"key": "cantidad", "label": "Cantidad", "tipo": "numero"},
            {"key": "estatus", "label": "Estatus", "tipo": "select", "opciones": ["Bueno", "Dañado", "Incompleto", "Otro"]},
            {"key": "destino", "label": "Destino", "tipo": "texto"},
        ],
        "filas_minimas": 22,
        "firmas": ["Firma de quien recibe", "Firma de quien entrega"],
        "firmas_estilo_simple": True,
    },
    "F-CLA-015": {
        "nombre": "Check List Semanal Orden-Limpieza Unidades",
        "tipo": "checklist2",
        "opciones": ["SE REALIZÓ", "NO SE REALIZÓ"],
        "header": [
            {"key": "unidad", "label": "Unidad", "tipo": "texto", "mayusculas": True},
            {"key": "placas", "label": "Placas", "tipo": "texto", "mayusculas": True},
            {"key": "operador", "label": "Operador", "tipo": "texto", "mayusculas": True},
        ],
        "secciones": [
            {"titulo": "CABINA INTERIOR", "items": [
                "Piso y alfombras libres de basura, polvo y lodo.",
                "Asientos y vestiduras limpias y sin manchas visibles.",
                "Tablero, volante y controles libres de polvo.",
                "Compartimientos y guantera ordenados y libres de objetos innecesarios.",
                "Ventanas, espejos y parabrisas (por dentro) limpios.",
            ]},
            {"titulo": "CAJA / ÁREA DE CARGA (INTERIOR)", "items": [
                "Compartimientos y guantera ordenados y libres de objetos innecesarios.",
                "Paredes internas de la caja/contenedor limpias (sin marcas de lodo o grasa).",
                "Herramientas de apoyo (gatos, llaves) guardadas en su lugar y limpias.",
            ]},
            {"titulo": "CARROCERÍA (EXTERIOR)", "items": [
                "Carrocería lavada o limpiada (libre de lodo, polvo excesivo o suciedad visible).",
                "Faros, luces traseras y direccionales limpios y visibles.",
                "Rines y llantas (laterales) limpias de lodo seco o excesivo.",
            ]},
            {"titulo": "DOCUMENTACIÓN Y SEGURIDAD (ORDEN)", "items": [
                "Toda la documentación de la unidad (copias) organizada y accesible.",
                "Extintor y equipo de emergencia limpios y visibles.",
            ]},
        ],
        "version": "0",
        "fecha_emision": "22/10/2025",
        "fecha_revision": "22/10/2025",
        "obs_label": "INF",
        "header_en_tabla": True,
        "firmas": ["Responsable de Unidad", "Responsable del Área"],
    },
    "F-CLA-016": {
        "nombre": "Traspaso de Material — Centro de Carga",
        "tipo": "tabla",
        "header": [{"key": "fecha", "label": "Fecha", "tipo": "fecha"}],
        "columnas": [
            {"key": "numero_parte", "label": "Número de parte", "tipo": "texto"},
            {"key": "numero_parte_2", "label": "Número de parte II", "tipo": "texto"},
            {"key": "origen", "label": "Origen", "tipo": "texto"},
            {"key": "cantidad", "label": "Cantidad", "tipo": "numero"},
        ],
        "filas_minimas": 22,
        "firmas": ["Firma de quien recibe", "Firma de quien entrega"],
        "firmas_estilo_simple": True,
    },
}

def _esc_pdf(s):
    """Escapa texto libre (escrito por la persona) para insertarlo seguro
    dentro de un Paragraph de reportlab, que interpreta el texto como XML."""
    from xml.sax.saxutils import escape
    return escape(str(s if s is not None else ""))

_DIAS_ES  = ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"]
_MESES_ES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio",
             "agosto", "septiembre", "octubre", "noviembre", "diciembre"]

def _fecha_larga_es(dt):
    """'jueves, 10 de diciembre de 2026' — sin depender del locale del
    servidor (Railway no siempre trae instalado el locale es_MX)."""
    return f"{_DIAS_ES[dt.weekday()]}, {dt.day} de {_MESES_ES[dt.month - 1]} de {dt.year}"

def _firma_flowable(firma_b64, ancho, alto, estilo_linea, halign="LEFT"):
    """Si llegó una firma dibujada (base64, desde el pad del iPad) la decodifica
    e incrusta como imagen; si no hay firma o no se puede leer, regresa una
    línea en blanco para firmar a mano."""
    from reportlab.platypus import Image, Paragraph
    firma_b64 = (firma_b64 or "").strip()
    if firma_b64:
        try:
            import re as _re
            m = _re.match(r"^data:image/\w+;base64,(.*)$", firma_b64, _re.S)
            raw = m.group(1) if m else firma_b64
            firma_bytes = base64.b64decode(raw)
            firma_buf = io.BytesIO(firma_bytes)
            img = Image(firma_buf, width=ancho, height=alto, kind="proportional")
            img.hAlign = halign
            return img
        except Exception as ex:
            print(f"⚠ No se pudo incrustar una firma de checklist: {ex}")
    return Paragraph("________________________________", estilo_linea)

def generar_checklist_pdf(codigo, schema, datos, nombre_usuario):
    """Genera el PDF descargable de un checklist lleno, armado como una
    tabla/rejilla — igual que se ve e imprime el formato oficial en Excel —
    y no solo como texto corrido. Mismo espíritu que el F-CLA-021: se llena,
    se genera el documento y la persona lo manda por correo a quien
    corresponda; la app no manda el correo."""
    from reportlab.lib.pagesizes import letter, landscape
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, Image

    NEGRO       = colors.HexColor("#05070A")
    AZUL        = colors.HexColor("#1D9BD7")
    GRIS        = colors.HexColor("#6B7280")
    GRIS_CLARO  = colors.HexColor("#F3F4F6")
    GRIS_BORDE  = colors.HexColor("#9CA3AF")
    VERDE_MARCA = colors.HexColor("#A7F3D0")

    tipo = schema["tipo"]
    pagesize = landscape(letter) if tipo == "checklist4" else letter

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=pagesize,
                             topMargin=14*mm, bottomMargin=14*mm,
                             leftMargin=12*mm, rightMargin=12*mm)
    ANCHO = doc.width  # en puntos — todo el ancho útil de la hoja

    estilos = getSampleStyleSheet()
    normal   = ParagraphStyle("normal9", parent=estilos["Normal"], fontSize=9, leading=12)
    normal_c = ParagraphStyle("normal9c", parent=normal, alignment=TA_CENTER)
    celda    = ParagraphStyle("celda", parent=estilos["Normal"], fontSize=8.5, leading=10.5)
    celda_c  = ParagraphStyle("celda_c", parent=celda, alignment=TA_CENTER)
    th_cel   = ParagraphStyle("th", parent=celda_c, textColor=colors.white, fontName="Helvetica-Bold")
    th_cel_l = ParagraphStyle("th_l", parent=th_cel, alignment=TA_LEFT)
    pie      = ParagraphStyle("pie", parent=estilos["Normal"], fontSize=8, textColor=GRIS, fontName="Helvetica-Oblique")

    story = []

    # ── Encabezado: igual que trae impreso el formato oficial — el logo de
    # Grupo Luqross a la izquierda, el de Luqross Automotriz a la derecha, y
    # en medio el nombre del formato + código/versión ───────────────────────
    def _logo_cell(path, ancho_mm, alto_mm, texto_fallback):
        """Logo real si el archivo está presente (como en el servidor); si no
        (p.ej. corriendo fuera del repo), un texto de respaldo para que el
        documento no se rompa."""
        if os.path.exists(path):
            return Image(path, width=ancho_mm*mm, height=alto_mm*mm, kind="proportional")
        return Paragraph(f"<b>{_esc_pdf(texto_fallback)}</b>",
                          ParagraphStyle("logotxt", parent=estilos["Normal"], fontSize=10,
                                         alignment=TA_CENTER, textColor=NEGRO))

    logo_izq = _logo_cell("static/logo_grupo_luqross.png", 20, 20, "GRUPO\nLUQROSS")
    logo_der = _logo_cell("static/logo.png", 20, 20, "LUQROSS\nAUTOMOTRIZ")
    titulo_p = Paragraph(f"<b>{_esc_pdf(schema['nombre'])}</b>",
                          ParagraphStyle("titulo", parent=estilos["Normal"], fontSize=13,
                                         alignment=TA_CENTER, textColor=NEGRO))
    codigo_txt = f"<b>Código:</b> {_esc_pdf(codigo)}"
    codigo_txt += f"<br/><b>Versión:</b> {_esc_pdf(schema['version'])}" if schema.get("version") else \
                  f"<br/><b>Generado:</b> {datetime.now().strftime('%d/%m/%Y %H:%M')}"
    codigo_p = Paragraph(codigo_txt,
                          ParagraphStyle("codigo", parent=estilos["Normal"], fontSize=8,
                                         alignment=TA_CENTER, textColor=GRIS))
    encabezado_tabla = Table([[logo_izq, titulo_p, codigo_p, logo_der]],
                              colWidths=[ANCHO*0.16, ANCHO*0.42, ANCHO*0.22, ANCHO*0.20])
    encabezado_tabla.setStyle(TableStyle([
        ("BOX", (0,0), (-1,-1), 1.2, NEGRO),
        ("INNERGRID", (0,0), (-1,-1), 0.6, GRIS_BORDE),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("ALIGN", (0,0), (0,0), "CENTER"), ("ALIGN", (3,0), (3,0), "CENTER"),
        ("TOPPADDING", (0,0), (-1,-1), 6), ("BOTTOMPADDING", (0,0), (-1,-1), 6),
        ("LEFTPADDING", (0,0), (-1,-1), 8), ("RIGHTPADDING", (0,0), (-1,-1), 8),
    ]))
    story.append(encabezado_tabla)

    if schema.get("fecha_emision") or schema.get("fecha_revision"):
        fechas_tabla = Table([[
            Paragraph(f"<b>Fecha de Emisión:</b> {_esc_pdf(schema.get('fecha_emision') or '—')}", celda),
            Paragraph(f"<b>Fecha de Última Revisión:</b> {_esc_pdf(schema.get('fecha_revision') or '—')}", celda),
        ]], colWidths=[ANCHO/2, ANCHO/2])
        fechas_tabla.setStyle(TableStyle([
            ("BOX", (0,0), (-1,-1), 0.6, GRIS_BORDE), ("INNERGRID", (0,0), (-1,-1), 0.5, GRIS_BORDE),
            ("TOPPADDING", (0,0), (-1,-1), 4), ("BOTTOMPADDING", (0,0), (-1,-1), 4),
            ("LEFTPADDING", (0,0), (-1,-1), 8),
        ]))
        story.append(fechas_tabla)
    story.append(Spacer(1, 10))

    header_en_tabla = bool(schema.get("header_en_tabla"))

    # Título grande + fecha de hoy en español, igual que en la hoja impresa
    # (solo para los formatos que piden encabezado completo tipo membrete) —
    # con los iconos de las marcas del grupo, igual que trae el Excel oficial.
    if header_en_tabla:
        iconos_path = "static/iconos_formato.png"
        titulo_cols = []
        if os.path.exists(iconos_path):
            icono_img = Image(iconos_path, width=20*mm, height=9.6*mm, kind="proportional")
            titulo_cols.append(icono_img)
        titulo_cols.append(Paragraph(f"<b>{_esc_pdf(schema['nombre']).upper()}</b>",
                      ParagraphStyle("titulogde", parent=estilos["Normal"], fontSize=15, textColor=NEGRO)))
        titulo_cols.append(Paragraph(_esc_pdf(_fecha_larga_es(datetime.now())),
                      ParagraphStyle("fechahoy", parent=estilos["Normal"], fontSize=9,
                                     alignment=TA_RIGHT, textColor=GRIS)))
        if len(titulo_cols) == 3:
            anchos_titulo = [ANCHO*0.17, ANCHO*0.55, ANCHO*0.28]
        else:
            anchos_titulo = [ANCHO*0.68, ANCHO*0.32]
        fila_titulo = Table([titulo_cols], colWidths=anchos_titulo)
        fila_titulo.setStyle(TableStyle([("VALIGN", (0,0), (-1,-1), "MIDDLE")]))
        story.append(fila_titulo)
        story.append(Spacer(1, 8))

    # ── Campos de encabezado (Unidad, Operador, Fecha, etc.) — en caja aparte,
    # salvo que el formato pida mostrarlos dentro de la propia rejilla (como
    # trae F-CLA-015 de fábrica: "UNIDAD: ___  OPERADOR: ___" en el propio
    # renglón de encabezado de la tabla) ────────────────────────────────────
    def _val_header(campo):
        """Valor de un campo de encabezado, forzando MAYÚSCULAS cuando el
        campo lo pide (p.ej. Unidad/Operador/Placas) — por si el navegador
        no llegó a aplicar el oninput (API directa, JS deshabilitado, etc.)."""
        val = (datos.get("header") or {}).get(campo["key"], "")
        return val.upper() if campo.get("mayusculas") and val else val

    campos_header = schema.get("header", [])
    if campos_header and not header_en_tabla:
        filas_h, fila_act = [], []
        for campo in campos_header:
            val = _val_header(campo)
            fila_act.append(Paragraph(f"<b>{_esc_pdf(campo['label'])}:</b> {_esc_pdf(val) or '—'}", celda))
            if len(fila_act) == 2:
                filas_h.append(fila_act); fila_act = []
        if fila_act:
            fila_act.append(Paragraph("", celda))
            filas_h.append(fila_act)
        th = Table(filas_h, colWidths=[ANCHO/2, ANCHO/2])
        th.setStyle(TableStyle([
            ("BOX", (0,0), (-1,-1), 0.75, GRIS_BORDE),
            ("INNERGRID", (0,0), (-1,-1), 0.5, GRIS_BORDE),
            ("BACKGROUND", (0,0), (-1,-1), GRIS_CLARO),
            ("LEFTPADDING", (0,0), (-1,-1), 8),
            ("TOPPADDING", (0,0), (-1,-1), 5), ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ]))
        story.append(th)
        story.append(Spacer(1, 10))

    if tipo in ("checklist2", "checklist4"):
        # Una sola rejilla continua (# | Descripción | una columna por opción,
        # marcada en verde | observación opcional), con los separadores de
        # sección como renglones de la misma tabla — igual que imprime el
        # Excel oficial, en vez de bloques sueltos con espacio entre ellos.
        opciones = schema["opciones"]
        n_op = len(opciones)
        obs_label = schema.get("obs_label")  # None → sin columna de observación (fiel al original, p.ej. F-CLA-001)
        col_num = 9*mm
        col_obs = 34*mm if obs_label else 0
        col_op  = 15*mm if n_op <= 2 else 13*mm
        col_desc = ANCHO - col_num - col_obs - (col_op * n_op)
        anchos = [col_num, col_desc] + [col_op]*n_op + ([col_obs] if obs_label else [])

        if header_en_tabla and campos_header:
            partes = []
            for campo in campos_header:
                val = _val_header(campo)
                partes.append(f"{_esc_pdf(campo['label']).upper()}: {_esc_pdf(val) or '_____'}")
            col1_header = Paragraph("&nbsp;&nbsp;&nbsp;&nbsp;".join(partes), th_cel_l)
        else:
            col1_header = Paragraph(f"<b>{_esc_pdf(schema.get('desc_label', 'DESCRIPCION'))}</b>", th_cel)

        encabezado = [Paragraph("", th_cel), col1_header]
        encabezado += [Paragraph(f"<b>{_esc_pdf(op)}</b>", ParagraphStyle("opth", parent=th_cel, fontSize=6.8)) for op in opciones]
        if obs_label:
            encabezado += [Paragraph(f"<b>{_esc_pdf(obs_label)}</b>", th_cel)]

        filas = [encabezado]
        marcas = []       # (columna, fila) de cada opción marcada, para resaltarla en verde
        filas_banda = []  # fila de cada separador de sección, para pintarla de negro y fusionarla

        for si, seccion in enumerate(schema["secciones"], 1):
            filas_banda.append(len(filas))
            # Igual que en el Excel oficial: el número de la sección se queda
            # en su propia columna (no se fusiona), y el título ocupa el resto
            # del renglón — por eso el título en el esquema va sin el número.
            num_sec = Paragraph(f"<b>{si}</b>",
                                 ParagraphStyle("secnum", parent=celda_c, fontSize=10.5))
            titulo_banda = Paragraph(f"<b>{_esc_pdf(seccion['titulo'])}</b>",
                                      ParagraphStyle("sec", parent=estilos["Normal"], fontSize=10.5,
                                                      alignment=TA_CENTER, textColor=NEGRO))
            filas.append([num_sec, titulo_banda] + [""] * (len(anchos) - 2))

            for ii, item in enumerate(seccion["items"], 1):
                clave = f"{si-1}.{ii-1}"
                resp = ((datos.get("items") or {}).get(clave) or {})
                valor = resp.get("valor") or ""
                obs = resp.get("obs") or ""
                fila_idx = len(filas)
                fila = [Paragraph(f"{si}.{ii}", celda_c), Paragraph(_esc_pdf(item), celda)]
                for oi, op in enumerate(opciones):
                    seleccionada = (valor == op)
                    marca = "X" if seleccionada else ""
                    fila.append(Paragraph(f"<b>{marca}</b>" if seleccionada else marca,
                                           ParagraphStyle("chk", parent=celda_c, fontSize=10,
                                                           textColor=colors.HexColor("#065F46") if seleccionada else NEGRO)))
                    if seleccionada:
                        marcas.append((2 + oi, fila_idx))
                if obs_label:
                    fila.append(Paragraph(_esc_pdf(obs) or "—", celda))
                filas.append(fila)

        tabla = Table(filas, colWidths=anchos, repeatRows=1)
        estilo_tabla = [
            ("BOX", (0,0), (-1,-1), 0.9, NEGRO),
            ("INNERGRID", (0,0), (-1,-1), 0.5, GRIS_BORDE),
            ("BACKGROUND", (0,0), (-1,0), AZUL),
            ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
            ("TOPPADDING", (0,0), (-1,-1), 3), ("BOTTOMPADDING", (0,0), (-1,-1), 3),
            ("LEFTPADDING", (0,0), (-1,-1), 4), ("RIGHTPADDING", (0,0), (-1,-1), 4),
        ]
        for fi in filas_banda:
            estilo_tabla += [
                ("SPAN", (1, fi), (-1, fi)),
                ("BACKGROUND", (0, fi), (-1, fi), GRIS_CLARO),
                ("TOPPADDING", (0, fi), (-1, fi), 5), ("BOTTOMPADDING", (0, fi), (-1, fi), 5),
                ("LEFTPADDING", (0, fi), (-1, fi), 6),
            ]
        # Resalta en verde la opción marcada de cada renglón.
        for col_m, fila_m in marcas:
            estilo_tabla.append(("BACKGROUND", (col_m, fila_m), (col_m, fila_m), VERDE_MARCA))
        tabla.setStyle(TableStyle(estilo_tabla))
        story.append(tabla)
        story.append(Spacer(1, 10))

    elif tipo == "tabla":
        # Igual que el Excel oficial (F-CLA-009/016): la rejilla siempre trae
        # el mismo número de renglones numerados (filas_minimas, 22 de
        # fábrica), con los capturados arriba y el resto en blanco — nunca
        # se recorta a solo las filas con datos — y la numeración va fuera
        # de la caja de la tabla, sin encabezado propio, tal como se ve en
        # el formato impreso.
        columnas = schema["columnas"]
        min_filas = schema.get("filas_minimas", 22)
        num_c = ParagraphStyle("numfila", parent=celda_c, fontSize=7.5, textColor=GRIS)
        filas_datos = datos.get("filas") or []
        filas_con_datos = [
            f for f in filas_datos
            if any(str(f.get(c["key"], "") or "").strip() for c in columnas)
        ]
        total_filas = max(min_filas, len(filas_con_datos))
        encabezado = [""] + [Paragraph(f"<b>{_esc_pdf(c['label'])}</b>", th_cel) for c in columnas]
        filas = [encabezado]
        for i in range(total_filas):
            if i < len(filas_con_datos):
                fila_datos = filas_con_datos[i]
                celdas = [Paragraph(_esc_pdf(fila_datos.get(c["key"], "")), celda) for c in columnas]
            else:
                celdas = [Paragraph("", celda) for _ in columnas]
            filas.append([Paragraph(str(i + 1), num_c)] + celdas)
        ancho_num = 9 * mm
        ancho_col = (ANCHO - ancho_num) / len(columnas)
        tabla = Table(filas, colWidths=[ancho_num] + [ancho_col]*len(columnas), repeatRows=1)
        tabla.setStyle(TableStyle([
            ("BOX", (1,0), (-1,-1), 0.9, NEGRO),
            ("INNERGRID", (1,0), (-1,-1), 0.5, GRIS_BORDE),
            ("BACKGROUND", (1,0), (-1,0), AZUL),
            ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
            ("ALIGN", (0,1), (0,-1), "CENTER"),
            ("TOPPADDING", (0,0), (-1,-1), 4), ("BOTTOMPADDING", (0,0), (-1,-1), 4),
            ("ROWBACKGROUNDS", (1,1), (-1,-1), [colors.white, GRIS_CLARO]),
        ]))
        story.append(tabla)

    # ── Firma(s): si llegó(n) dibujada(s) en el iPad (dedo o Apple Pencil) se
    # incrusta(n) como imagen; si no, se deja la línea en blanco para firmar
    # a mano al imprimir ─────────────────────────────────────────────────────
    if schema.get("firmas"):
        # Igual que el recuadro del Excel oficial: el puesto arriba
        # ("RESPONSABLE DE UNIDAD"), la firma en medio, y "NOMBRE FIRMA"
        # debajo de la línea.
        etiqueta_rol_c = ParagraphStyle("rolfirma", parent=celda_c, fontName="Helvetica-Bold", fontSize=9)
        nombre_firma_c = ParagraphStyle("nombrefirma", parent=celda_c, fontName="Helvetica-Bold", fontSize=8.5)
        etiquetas = schema["firmas"]
        firmas_datos = datos.get("firmas") or []
        n = len(etiquetas)
        # Las tablas (F-CLA-009/016) traen en el Excel oficial solo la línea
        # y, debajo, "FIRMA DE QUIEN RECIBE/ENTREGA" — sin rol arriba ni
        # "NOMBRE FIRMA" aparte, a diferencia de los checklists (001/007/015).
        estilo_simple = bool(schema.get("firmas_estilo_simple"))
        bloques = []
        for i, etiqueta in enumerate(etiquetas):
            firma_b64 = firmas_datos[i] if i < len(firmas_datos) else None
            img_o_linea = _firma_flowable(firma_b64, 55*mm, 26*mm, normal_c, halign="CENTER")
            if estilo_simple:
                etiqueta_p = Paragraph(_esc_pdf(etiqueta).upper(), etiqueta_rol_c)
                bloques.append([img_o_linea, Spacer(1, 3), etiqueta_p])
            else:
                rol_p = Paragraph(_esc_pdf(etiqueta).upper(), etiqueta_rol_c)
                nombre_firma_p = Paragraph("NOMBRE FIRMA", nombre_firma_c)
                bloques.append([rol_p, Spacer(1, 6), img_o_linea, Spacer(1, 2), nombre_firma_p])
        story.append(Spacer(1, 22))
        fila_firmas = Table([bloques], colWidths=[ANCHO/n]*n)
        fila_firmas.setStyle(TableStyle([("VALIGN", (0,0), (-1,-1), "BOTTOM")]))
        story.append(fila_firmas)
    elif schema.get("firma"):
        story.append(Spacer(1, 18))
        story.append(_firma_flowable(datos.get("firma"), 70*mm, 32*mm, normal, halign="LEFT"))
        story.append(Paragraph(_esc_pdf(schema["firma"]), celda))

    story.append(Spacer(1, 14))
    story.append(Paragraph(f"Llenado por: {_esc_pdf(nombre_usuario) or '—'}", pie))
    story.append(Paragraph("Recuerda enviar este documento por correo a quien corresponda el mismo día.", pie))

    doc.build(story)
    buffer.seek(0)
    return buffer

# ── Base de datos PostgreSQL ───────────────────────────────────────────────
DATABASE_URL = os.environ.get("DATABASE_URL", "")

def get_conn():
    url = DATABASE_URL
    # Railway requiere SSL
    if "sslmode" not in url:
        url += "?sslmode=require"
    return psycopg2.connect(url, cursor_factory=RealDictCursor)

def init_db():
    """Crear tablas si no existen"""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS colaboradores (
            nombre TEXT PRIMARY KEY,
            puesto TEXT,
            actividades JSONB,
            actividades_inactivas JSONB DEFAULT '[]'::jsonb,
            activo BOOLEAN DEFAULT TRUE,
            foto_data BYTEA,
            foto_tipo TEXT
        );
        CREATE TABLE IF NOT EXISTS evaluaciones (
            id SERIAL PRIMARY KEY,
            colaborador TEXT,
            anio INT,
            mes INT,
            dia INT,
            calificaciones JSONB,
            promedio FLOAT,
            pct FLOAT,
            guardado TEXT,
            UNIQUE(colaborador, anio, mes, dia)
        );
        CREATE TABLE IF NOT EXISTS incidencias (
            id SERIAL PRIMARY KEY,
            fecha TEXT,
            colaborador TEXT,
            tipo TEXT,
            responsable TEXT,
            ingresado_por TEXT,
            observaciones TEXT,
            estatus TEXT DEFAULT 'Abierta',
            solucion TEXT,
            resuelto_por TEXT,
            fecha_resolucion TEXT,
            foto TEXT,
            foto_data BYTEA,
            foto_tipo TEXT
        );
        CREATE TABLE IF NOT EXISTS horas (
            id SERIAL PRIMARY KEY,
            colaborador TEXT,
            fecha TEXT,
            tipo_ruta TEXT,
            destino TEXT,
            horas JSONB,
            minutos_prep INT,
            minutos_ruta INT,
            meta_prep INT,
            efic_prep FLOAT,
            nivel_prep TEXT,
            cumplimientos JSONB,
            guardado TEXT,
            UNIQUE(colaborador, fecha)
        );
        CREATE TABLE IF NOT EXISTS tiempos (
            id SERIAL PRIMARY KEY,
            fecha TEXT,
            colaborador TEXT,
            tipo_ruta TEXT,
            modelo_tarea TEXT,
            minutos INT,
            meta_minutos INT,
            eficiencia FLOAT,
            nivel TEXT,
            observaciones TEXT
        );
        CREATE TABLE IF NOT EXISTS usuarios (
            id SERIAL PRIMARY KEY,
            nombre TEXT,
            usuario TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            password_salt TEXT NOT NULL,
            rol TEXT NOT NULL DEFAULT 'equipo',
            puestos_equipo JSONB DEFAULT '[]'::jsonb,
            activo BOOLEAN DEFAULT TRUE,
            creado TEXT
        );
        CREATE TABLE IF NOT EXISTS checklists_registro (
            id SERIAL PRIMARY KEY,
            codigo TEXT,
            usuario TEXT,
            datos JSONB,
            creado TEXT
        );
    """)
    # Migración: agrega la columna 'activo' si la tabla ya existía de antes
    # (bases de datos creadas antes de este cambio no la tienen).
    cur.execute("ALTER TABLE colaboradores ADD COLUMN IF NOT EXISTS activo BOOLEAN DEFAULT TRUE;")
    cur.execute("UPDATE colaboradores SET activo=TRUE WHERE activo IS NULL;")

    # Migración: fotos ahora se guardan en la base de datos (antes se guardaban
    # como archivo en el disco del contenedor, que Railway borra en cada
    # despliegue — por eso las fotos ya subidas se veían como ícono roto).
    cur.execute("ALTER TABLE colaboradores ADD COLUMN IF NOT EXISTS foto_data BYTEA;")
    cur.execute("ALTER TABLE colaboradores ADD COLUMN IF NOT EXISTS foto_tipo TEXT;")
    cur.execute("ALTER TABLE colaboradores ADD COLUMN IF NOT EXISTS actividades_inactivas JSONB DEFAULT '[]'::jsonb;")
    cur.execute("UPDATE colaboradores SET actividades_inactivas='[]'::jsonb WHERE actividades_inactivas IS NULL;")
    cur.execute("ALTER TABLE incidencias  ADD COLUMN IF NOT EXISTS foto_data BYTEA;")
    cur.execute("ALTER TABLE incidencias  ADD COLUMN IF NOT EXISTS foto_tipo TEXT;")
    # Las fotos de incidencias subidas antes de este cambio apuntaban a un archivo
    # en disco que ya no existe (se perdió en el despliegue) — se limpia la
    # referencia para que la tarjeta muestre "sin foto" en vez de un ícono roto.
    cur.execute("UPDATE incidencias SET foto=NULL WHERE foto LIKE '/static/incidencias/%';")
    conn.commit()
    cur.close()
    conn.close()

# Inicializar BD al arrancar
try:
    init_db()
except Exception as ex:
    print(f"⚠ Error iniciando BD: {ex}")

# ── Helpers BD ─────────────────────────────────────────────────────────────
def db_fetch(sql, params=()):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(sql, params)
    rows = cur.fetchall()
    cur.close(); conn.close()
    return [dict(r) for r in rows]

def db_exec(sql, params=()):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(sql, params)
    result = None
    try: result = cur.fetchone()
    except: pass
    conn.commit()
    cur.close(); conn.close()
    return dict(result) if result else None

def parse_lista_json(raw):
    """Devuelve una lista a partir de un campo guardado como lista JSON
    (ej. '["ANA","LUIS"]') o, si es un texto plano de un solo valor guardado
    antes de este cambio, lo envuelve en una lista de un elemento, para no
    romper datos ya guardados."""
    if not raw:
        return []
    try:
        v = json.loads(raw)
        if isinstance(v, list):
            return [str(x) for x in v if str(x).strip()]
    except Exception:
        pass
    return [raw]

def parse_colabs(raw):
    """Devuelve la lista de colaboradores involucrados en una incidencia."""
    return parse_lista_json(raw)

def js_str(s):
    """Escapa un texto para insertarlo de forma segura dentro de comillas
    simples en JS embebido en el HTML (evita romper el onclick si el nombre
    trae un apóstrofe, comilla o backslash)."""
    return str(s).replace("\\", "\\\\").replace("'", "\\'")

def fecha_anio_mes(fecha_str):
    """Extrae (anio, mes) del texto de fecha 'DD/MM/YYYY HH:MM' que se usa
    en incidencias. Devuelve (None, None) si no se puede interpretar."""
    try:
        dt = datetime.strptime((fecha_str or "").strip()[:10], "%d/%m/%Y")
        return dt.year, dt.month
    except Exception:
        return None, None

def sembrar_admin_inicial():
    """Si la tabla de usuarios está vacía (primera vez que corre este
    cambio), crea una cuenta de administrador con las mismas credenciales
    de APP_USER/APP_PASSWORD, para que el apartado Usuarios ya tenga una
    cuenta real que administrar y el acceso no dependa solo de la cuenta
    de emergencia por variables de entorno."""
    try:
        existentes = db_fetch("SELECT COUNT(*) AS n FROM usuarios")
        if existentes and existentes[0]["n"] > 0:
            return
        h, salt = hash_password(APP_PASSWORD)
        db_exec("""INSERT INTO usuarios (nombre, usuario, password_hash, password_salt, rol, puestos_equipo, activo, creado)
                   VALUES (%s,%s,%s,%s,'admin','[]'::jsonb,TRUE,%s)
                   ON CONFLICT (usuario) DO NOTHING""",
                ("Administrador", APP_USER, h, salt, datetime.now().strftime("%d/%m/%Y %H:%M")))
    except Exception as ex:
        print(f"⚠ Error creando usuario administrador inicial: {ex}")

try:
    sembrar_admin_inicial()
except Exception as ex:
    print(f"⚠ Error en sembrar_admin_inicial: {ex}")

# ── Modelos ────────────────────────────────────────────────────────────────
class Colaborador(BaseModel):
    nombre: str
    puestos: List[str]
    puesto_personalizado: Optional[str] = ""
    actividades: List[str]
    actividades_inactivas: Optional[List[str]] = []

class EvalDia(BaseModel):
    colaborador: str
    anio: int
    mes: int
    dia: int
    calificaciones: Dict[str, int]

class Incidencia(BaseModel):
    colaboradores: List[str]
    tipo: str
    tipo_personalizado: Optional[str] = ""
    responsable: str
    ingresado_por: Optional[str] = ""
    observaciones: Optional[str] = ""
    fecha: Optional[str] = ""  # "YYYY-MM-DD" si se registra en otra fecha; vacío = hoy

class RegistroHoras(BaseModel):
    colaborador: str
    fecha: str
    tipo_ruta: str
    destino: Optional[str] = ""
    horas: Dict[str, str]

class Tiempo(BaseModel):
    colaborador: str
    tipo_ruta: str
    modelo_tarea: str
    minutos: int
    observaciones: Optional[str] = ""

# ── API colaboradores ──────────────────────────────────────────────────────
@app.post("/api/colaborador")
def add_colab(c: Colaborador, request: Request):
    requerir_admin(request)
    puestos = [p.strip() for p in c.puestos if p and p.strip()]
    if "Otro" in puestos:
        puestos = [p for p in puestos if p != "Otro"]
        extra = (c.puesto_personalizado or "").strip()
        if extra:
            puestos.append(extra)
    if not puestos:
        raise HTTPException(400, "Selecciona al menos un tipo de puesto.")
    try:
        # INSERT ... ON CONFLICT: si el nombre ya existía (por ejemplo,
        # estaba desactivado), lo reactiva y actualiza sus datos en vez de
        # fallar por el nombre duplicado.
        db_exec("""INSERT INTO colaboradores (nombre,puesto,actividades,actividades_inactivas,activo)
                   VALUES (%s,%s,%s,%s,TRUE)
                   ON CONFLICT (nombre) DO UPDATE
                   SET puesto=EXCLUDED.puesto, actividades=EXCLUDED.actividades,
                       actividades_inactivas=EXCLUDED.actividades_inactivas, activo=TRUE""",
                (c.nombre.strip(), json.dumps(puestos), json.dumps(c.actividades),
                 json.dumps(c.actividades_inactivas or [])))
        return {"ok":True}
    except Exception as e:
        raise HTTPException(500, str(e))

@app.delete("/api/colaborador/{nombre}")
def del_colab(nombre:str, request: Request):
    """Desactiva al colaborador: deja de aparecer en las listas para
    registrar evaluaciones/incidencias/horas nuevas, pero su historial ya
    guardado se conserva tal cual."""
    requerir_admin(request)
    db_exec("UPDATE colaboradores SET activo=FALSE WHERE nombre=%s", (nombre.strip(),))
    return {"ok":True}

@app.patch("/api/colaborador/{nombre}/activar")
def reactivar_colab(nombre:str, request: Request):
    requerir_admin(request)
    db_exec("UPDATE colaboradores SET activo=TRUE WHERE nombre=%s", (nombre.strip(),))
    return {"ok":True}

@app.post("/api/colaborador/{nombre}/foto")
async def subir_foto(nombre:str, file:UploadFile=File(...)):
    contenido = await file.read()
    tipo = file.content_type or "image/jpeg"
    db_exec("UPDATE colaboradores SET foto_data=%s, foto_tipo=%s WHERE nombre=%s",
            (psycopg2.Binary(contenido), tipo, nombre.strip()))
    return {"ok":True}

@app.get("/foto-colaborador/{nombre}")
def foto_colaborador(nombre: str):
    r = db_fetch("SELECT foto_data, foto_tipo FROM colaboradores WHERE nombre=%s", (nombre,))
    if not r or not r[0].get("foto_data"):
        raise HTTPException(status_code=404, detail="Sin foto")
    return Response(content=bytes(r[0]["foto_data"]), media_type=r[0].get("foto_tipo") or "image/jpeg")

@app.put("/api/colaborador/{nombre}/actividades")
def update_actividades(nombre:str, body:dict, request: Request):
    requerir_admin(request)
    db_exec("UPDATE colaboradores SET actividades=%s WHERE nombre=%s",
            (json.dumps(body.get("actividades",[])), nombre))
    return {"ok":True}

# ── API usuarios (acceso a la app) ──────────────────────────────────────────
class UsuarioIn(BaseModel):
    nombre: str
    usuario: str
    password: Optional[str] = None
    rol: str  # "admin" | "equipo"
    puestos_equipo: Optional[List[str]] = []

@app.get("/api/usuarios")
def listar_usuarios(request: Request):
    requerir_admin(request)
    rows = db_fetch("SELECT id, nombre, usuario, rol, puestos_equipo, activo FROM usuarios ORDER BY nombre")
    for r in rows:
        if isinstance(r.get("puestos_equipo"), str):
            r["puestos_equipo"] = parse_lista_json(r["puestos_equipo"])
        elif r.get("puestos_equipo") is None:
            r["puestos_equipo"] = []
    return rows

@app.post("/api/usuario")
def crear_usuario(u: UsuarioIn, request: Request):
    requerir_admin(request)
    nombre = (u.nombre or "").strip()
    usuario = (u.usuario or "").strip()
    rol = (u.rol or "").strip()
    if not nombre or not usuario:
        raise HTTPException(400, "Falta el nombre o el usuario.")
    if rol not in ("admin", "equipo"):
        raise HTTPException(400, "Rol inválido.")
    if rol == "equipo" and not (u.puestos_equipo or []):
        raise HTTPException(400, "Marca al menos un puesto a su cargo para un rol de equipo.")
    if not u.password or len(u.password) < 4:
        raise HTTPException(400, "La contraseña debe tener al menos 4 caracteres.")
    existe = db_fetch("SELECT 1 FROM usuarios WHERE usuario=%s", (usuario,))
    if existe:
        raise HTTPException(400, "Ese nombre de usuario ya existe.")
    h, salt = hash_password(u.password)
    try:
        db_exec("""INSERT INTO usuarios (nombre, usuario, password_hash, password_salt, rol, puestos_equipo, activo, creado)
                   VALUES (%s,%s,%s,%s,%s,%s,TRUE,%s)""",
                (nombre, usuario, h, salt, rol, json.dumps(u.puestos_equipo or []),
                 datetime.now().strftime("%d/%m/%Y %H:%M")))
        return {"ok": True}
    except Exception as e:
        raise HTTPException(500, str(e))

@app.put("/api/usuario/{usuario}")
def editar_usuario(usuario: str, u: UsuarioIn, request: Request):
    requerir_admin(request)
    rol = (u.rol or "").strip()
    if rol not in ("admin", "equipo"):
        raise HTTPException(400, "Rol inválido.")
    if rol == "equipo" and not (u.puestos_equipo or []):
        raise HTTPException(400, "Marca al menos un puesto a su cargo para un rol de equipo.")
    db_exec("""UPDATE usuarios SET nombre=%s, rol=%s, puestos_equipo=%s WHERE usuario=%s""",
            ((u.nombre or "").strip(), rol, json.dumps(u.puestos_equipo or []), usuario.strip()))
    if u.password:
        if len(u.password) < 4:
            raise HTTPException(400, "La contraseña debe tener al menos 4 caracteres.")
        h, salt = hash_password(u.password)
        db_exec("UPDATE usuarios SET password_hash=%s, password_salt=%s WHERE usuario=%s",
                (h, salt, usuario.strip()))
    return {"ok": True}

@app.delete("/api/usuario/{usuario}")
def desactivar_usuario(usuario: str, request: Request):
    admin_act = requerir_admin(request)
    if admin_act.get("usuario") == usuario.strip():
        raise HTTPException(400, "No puedes desactivar tu propia cuenta.")
    fila = db_fetch("SELECT rol FROM usuarios WHERE usuario=%s", (usuario.strip(),))
    if fila and fila[0]["rol"] == "admin":
        n_admins = db_fetch("SELECT COUNT(*) AS n FROM usuarios WHERE rol='admin' AND activo=TRUE")
        if n_admins and n_admins[0]["n"] <= 1:
            raise HTTPException(400, "No puedes desactivar al único administrador.")
    db_exec("UPDATE usuarios SET activo=FALSE WHERE usuario=%s", (usuario.strip(),))
    return {"ok": True}

@app.patch("/api/usuario/{usuario}/activar")
def reactivar_usuario(usuario: str, request: Request):
    requerir_admin(request)
    db_exec("UPDATE usuarios SET activo=TRUE WHERE usuario=%s", (usuario.strip(),))
    return {"ok": True}

# ── API evaluaciones diarias ──────────────────────────────────────────────
@app.post("/api/evaluacion")
def guardar_eval(e: EvalDia, request: Request):
    colab_row = db_fetch("SELECT puesto FROM colaboradores WHERE nombre=%s", (e.colaborador,))
    puestos_colab = parse_lista_json(colab_row[0].get("puesto")) if colab_row else []
    usuario_act = usuario_actual(request)
    if not usuario_act.get("es_admin"):
        puestos_cargo = set(usuario_act.get("puestos_equipo") or [])
        if not (set(puestos_colab) & puestos_cargo):
            raise HTTPException(403, "No tienes permiso para evaluar a este colaborador.")
    puesto_principal = puestos_colab[0] if puestos_colab else ""
    promedio = round(promedio_ponderado(e.calificaciones, puesto_principal), 2)
    pct = round((promedio/5)*100,1)
    db_exec("""INSERT INTO evaluaciones (colaborador,anio,mes,dia,calificaciones,promedio,pct,guardado)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (colaborador,anio,mes,dia)
               DO UPDATE SET calificaciones=%s, promedio=%s, pct=%s, guardado=%s""",
            (e.colaborador, e.anio, e.mes, e.dia, json.dumps(e.calificaciones), promedio, pct,
             datetime.now().strftime("%d/%m/%Y %H:%M"),
             json.dumps(e.calificaciones), promedio, pct, datetime.now().strftime("%d/%m/%Y %H:%M")))
    return {"ok":True,"pct":pct}

# ── Respaldo completo ────────────────────────────────────────────────────────
@app.get("/api/backup")
def backup(request: Request):
    """Descarga un JSON con todo lo guardado en la base de datos (colaboradores,
    evaluaciones, incidencias, horas y tiempos), por si algo falla en Railway
    o necesitas recuperar información. Solo para administradores: incluye a
    TODOS los colaboradores, sin el filtro por equipo."""
    requerir_admin(request)
    datos = {
        "generado": datetime.now().strftime("%d/%m/%Y %H:%M"),
        "colaboradores": db_fetch("SELECT nombre, puesto, actividades, actividades_inactivas, activo FROM colaboradores ORDER BY nombre"),
        "evaluaciones": db_fetch("SELECT * FROM evaluaciones ORDER BY anio,mes,dia"),
        "incidencias": db_fetch("SELECT id, fecha, colaborador, tipo, responsable, ingresado_por, observaciones, estatus, solucion, resuelto_por, fecha_resolucion, foto FROM incidencias ORDER BY id"),
        "horas": db_fetch("SELECT * FROM horas ORDER BY id"),
        "tiempos": db_fetch("SELECT * FROM tiempos ORDER BY id"),
    }
    contenido = json.dumps(datos, indent=2, ensure_ascii=False, default=str)
    nombre_archivo = f"respaldo_luqross_{datetime.now().strftime('%Y%m%d_%H%M')}.json"
    return Response(
        content=contenido,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{nombre_archivo}"'},
    )

@app.get("/api/backup-completo")
def backup_completo(request: Request):
    """Respaldo TEMPORAL para la unificación con Escanner (mismo proceso que ya se hizo
    con Etiquetas). A diferencia de /api/backup, este SÍ incluye las fotos de colaboradores
    e incidencias (como base64, ya que se guardan en la base como BYTEA), la tabla
    checklists_registro completa, y la tabla usuarios (solo como respaldo histórico de
    quién tenía cuenta y con qué rol -- sin los hashes de contraseña -- porque el login
    propio de esta app se va a eliminar al unificar con Escanner). Quitar esta ruta en
    cuanto se confirme que el respaldo descargado está completo y correcto."""
    requerir_admin(request)

    def con_foto_b64(fila):
        data = fila.pop("foto_data", None)
        tipo = fila.pop("foto_tipo", None)
        if data is not None:
            fila["foto_base64"] = base64.b64encode(bytes(data)).decode("ascii")
            fila["foto_mime"] = tipo
        return fila

    colaboradores = db_fetch(
        "SELECT nombre, puesto, actividades, actividades_inactivas, activo, foto_data, foto_tipo "
        "FROM colaboradores ORDER BY nombre"
    )
    colaboradores = [con_foto_b64(c) for c in colaboradores]

    incidencias = db_fetch(
        "SELECT id, fecha, colaborador, tipo, responsable, ingresado_por, observaciones, estatus, "
        "solucion, resuelto_por, fecha_resolucion, foto, foto_data, foto_tipo FROM incidencias ORDER BY id"
    )
    incidencias = [con_foto_b64(i) for i in incidencias]

    datos = {
        "generado": datetime.now().strftime("%d/%m/%Y %H:%M"),
        "colaboradores": colaboradores,
        "evaluaciones": db_fetch("SELECT * FROM evaluaciones ORDER BY anio,mes,dia"),
        "incidencias": incidencias,
        "horas": db_fetch("SELECT * FROM horas ORDER BY id"),
        "tiempos": db_fetch("SELECT * FROM tiempos ORDER BY id"),
        "checklists_registro": db_fetch("SELECT * FROM checklists_registro ORDER BY id"),
        "usuarios": db_fetch(
            "SELECT id, nombre, usuario, rol, puestos_equipo, activo, creado FROM usuarios ORDER BY id"
        ),
    }
    contenido = json.dumps(datos, indent=2, ensure_ascii=False, default=str)
    nombre_archivo = f"respaldo_completo_evaluaciones_{datetime.now().strftime('%Y%m%d_%H%M')}.json"
    return Response(
        content=contenido,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{nombre_archivo}"'},
    )

@app.get("/api/exportar-evaluaciones")
def exportar_evaluaciones(anio: int, mes: int, request: Request):
    import openpyxl
    from openpyxl.styles import PatternFill, Font, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    MESES_ES = ["Enero","Febrero","Marzo","Abril","Mayo","Junio",
                "Julio","Agosto","Septiembre","Octubre","Noviembre","Diciembre"]
    nombre_mes = MESES_ES[mes-1]

    colaboradores = db_fetch("SELECT nombre, puesto, actividades, actividades_inactivas, activo FROM colaboradores ORDER BY nombre")
    for c in colaboradores:
        if isinstance(c.get("actividades"), str):
            c["actividades"] = json.loads(c["actividades"])
        c["puestos"] = parse_lista_json(c.get("puesto"))
    # Un usuario de equipo (Supervisor de Piso, Analista, etc.) solo exporta
    # las filas de los colaboradores que tiene a su cargo.
    colaboradores = filtrar_por_equipo(usuario_actual(request), colaboradores)

    evals = db_fetch("""SELECT * FROM evaluaciones WHERE anio=%s AND mes=%s ORDER BY colaborador, dia""",
                     (anio, mes))
    for e in evals:
        if isinstance(e.get("calificaciones"), str):
            e["calificaciones"] = json.loads(e["calificaciones"])

    # Conteo de incidencias por colaborador EN ESE MES (una incidencia puede
    # involucrar a varios). Se usa para restar del promedio global.
    inc_por_colab = {}
    for row in db_fetch("SELECT colaborador, fecha FROM incidencias"):
        a, m = fecha_anio_mes(row.get("fecha"))
        if a != anio or m != mes:
            continue
        for nombre in parse_colabs(row.get("colaborador")):
            inc_por_colab[nombre] = inc_por_colab.get(nombre, 0) + 1

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = f"Evaluaciones {nombre_mes} {anio}"

    # Estilos
    def estilo_header(fill_color="1a1a2e", font_color="FFFFFF", bold=True, size=11):
        return {
            "fill": PatternFill("solid", fgColor=fill_color),
            "font": Font(color=font_color, bold=bold, size=size, name="Calibri"),
            "alignment": Alignment(horizontal="center", vertical="center", wrap_text=True),
            "border": Border(
                left=Side(style="thin", color="888888"),
                right=Side(style="thin", color="888888"),
                top=Side(style="thin", color="888888"),
                bottom=Side(style="thin", color="888888")
            )
        }

    def aplicar_estilo(cell, **kwargs):
        for k, v in kwargs.items():
            setattr(cell, k, v)

    def color_pct(pct):
        if pct >= 80: return "1a7a4a"
        if pct >= 60: return "b45309"
        return "991b1b"

    fila = 1

    # ── TÍTULO ────────────────────────────────────────────────────────────
    ws.merge_cells(f"A{fila}:H{fila}")
    cell = ws.cell(fila, 1, f"LUQROSS AUTOMOTRIZ — EVALUACIONES {nombre_mes.upper()} {anio}")
    aplicar_estilo(cell, **estilo_header("0f172a", "f8fafc", bold=True, size=14))
    ws.row_dimensions[fila].height = 30
    fila += 2

    # ── SECCIÓN 1: RESUMEN DEL MES ────────────────────────────────────────
    ws.merge_cells(f"A{fila}:H{fila}")
    cell = ws.cell(fila, 1, f"RESUMEN DEL MES — {nombre_mes.upper()} {anio}")
    aplicar_estilo(cell, **estilo_header("1e3a5f", "93c5fd", bold=True, size=12))
    ws.row_dimensions[fila].height = 22
    fila += 1

    # Headers resumen
    headers_res = ["Colaborador","Puesto","Días Evaluados","Promedio Global %","Mejor Actividad","Actividad con menor pct","Incidencias","Descuento por Incidencias"]
    for col, h in enumerate(headers_res, 1):
        cell = ws.cell(fila, col, h)
        aplicar_estilo(cell, **estilo_header("1e40af", "dbeafe"))
        ws.column_dimensions[get_column_letter(col)].width = 22
    ws.row_dimensions[fila].height = 18
    fila += 1

    # ── Primera pasada: promedio ponderado (actividades activas + incidencias)
    # de cada colaborador. Se necesita de antemano porque la evaluación del
    # Supervisor de Piso también depende del promedio de su equipo (choferes
    # y auxiliares) — ver segunda pasada más abajo.
    datos_colab = {}
    for colab in colaboradores:
        evals_colab = [e for e in evals if e["colaborador"] == colab["nombre"]]
        if not evals_colab:
            continue
        act_map = {}
        for e in evals_colab:
            for act, val in (e.get("calificaciones") or {}).items():
                if act not in act_map: act_map[act] = []
                act_map[act].append(val)
        act_promedios = {a: round(sum(v)/len(v)/5*100,1) for a,v in act_map.items()}
        # El promedio global y el "mejor/peor actividad" solo consideran las
        # actividades ACTUALMENTE ACTIVAS del puesto (igual que las tarjetas
        # de la app), para que ambos números coincidan. Las calificaciones de
        # actividades ya desactivadas NO se borran de la base de datos, solo
        # se excluyen de este promedio; si ese mes no hay datos de ninguna
        # actividad activa, se cae de regreso a todas las registradas.
        act_activas_upper = set(a.upper() for a in (colab.get("actividades") or []))
        act_prom_activas = {a: p for a, p in act_promedios.items() if a.upper() in act_activas_upper}
        base_prom_global = act_prom_activas or act_promedios
        puestos_colab = colab.get("puestos") or []
        puesto_principal = puestos_colab[0] if puestos_colab else ""
        # El peso por actividad (jerarquía de importancia) pondera estos
        # promedios en vez de promediarlos parejo.
        prom_global_bruto = round(promedio_ponderado(base_prom_global, puesto_principal), 1) if base_prom_global else 0
        n_inc = inc_por_colab.get(colab["nombre"], 0)
        # Cada incidencia del mes resta puntos porcentuales al promedio global final.
        descuento_inc = round(n_inc * PENALIZACION_POR_INCIDENCIA_PCT, 1)
        prom_sin_equipo = max(0, round(prom_global_bruto - descuento_inc, 1))
        base_mejor_peor = act_prom_activas or act_promedios
        mejor = max(base_mejor_peor, key=base_mejor_peor.get) if base_mejor_peor else "—"
        peor  = min(base_mejor_peor, key=base_mejor_peor.get) if base_mejor_peor else "—"
        datos_colab[colab["nombre"]] = {
            "dias": len(evals_colab), "act_promedios": act_promedios,
            "mejor": mejor, "peor": peor, "n_inc": n_inc,
            "descuento_inc": descuento_inc, "prom_sin_equipo": prom_sin_equipo,
            "puestos": puestos_colab,
        }

    # Promedio del equipo a cargo del Supervisor de Piso (choferes A/B y
    # auxiliares A/B), ya con su propio peso por actividad e incidencias.
    valores_equipo = [d["prom_sin_equipo"] for d in datos_colab.values()
                       if any(p in PUESTOS_EQUIPO_SUPERVISOR for p in d["puestos"])]
    promedio_equipo_supervisor = round(sum(valores_equipo)/len(valores_equipo), 1) if valores_equipo else None

    # ── Segunda pasada: construir las filas del Excel ────────────────────
    for colab in colaboradores:
        d = datos_colab.get(colab["nombre"])
        if not d:
            continue
        dias, act_promedios, mejor, peor, n_inc, descuento_inc = (
            d["dias"], d["act_promedios"], d["mejor"], d["peor"], d["n_inc"], d["descuento_inc"])
        prom_global = d["prom_sin_equipo"]

        # El Supervisor de Piso responde también por el desempeño de su
        # equipo: se le resta un % del "hueco" (100% - promedio del equipo).
        descuento_equipo = 0
        es_supervisor = "Supervisor de Piso" in d["puestos"]
        if es_supervisor and promedio_equipo_supervisor is not None:
            hueco_equipo = max(0, 100 - promedio_equipo_supervisor)
            descuento_equipo = round(hueco_equipo * PENALIZACION_EQUIPO_SUPERVISOR_PCT, 1)
            prom_global = max(0, round(prom_global - descuento_equipo, 1))

        descuento_total = round(descuento_inc + descuento_equipo, 1)
        txt_descuento = f"−{descuento_total}%" if descuento_total > 0 else "—"
        notas = []
        if n_inc > 0:
            notas.append(f"−{descuento_inc}% de incidencias")
        if descuento_equipo > 0:
            notas.append(f"−{descuento_equipo}% por equipo a cargo ({promedio_equipo_supervisor}%)")
        txt_prom_global = f"{prom_global}%\n(ya con {' y '.join(notas)})" if notas else f"{prom_global}%"

        vals = [colab["nombre"], ", ".join(d["puestos"]), dias, txt_prom_global,
                f"{mejor} ({act_promedios.get(mejor,0):.0f}%)",
                f"{peor} ({act_promedios.get(peor,0):.0f}%)", n_inc, txt_descuento]
        for col, v in enumerate(vals, 1):
            cell = ws.cell(fila, col, v)
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = Border(
                left=Side(style="thin", color="cccccc"),
                right=Side(style="thin", color="cccccc"),
                top=Side(style="thin", color="cccccc"),
                bottom=Side(style="thin", color="cccccc")
            )
            if col == 1:
                cell.font = Font(bold=True, name="Calibri")
            if col == 4:
                color = color_pct(prom_global)
                cell.fill = PatternFill("solid", fgColor=color)
                cell.font = Font(bold=True, color="FFFFFF", name="Calibri")
                if notas:
                    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
                    cell.font = Font(bold=True, color="FFFFFF", name="Calibri", size=9)
            if col == 8 and descuento_total > 0:
                cell.fill = PatternFill("solid", fgColor="fee2e2")
                cell.font = Font(bold=True, color="991b1b", name="Calibri")
        if notas:
            ws.row_dimensions[fila].height = 32 if len(notas) == 1 else 42
        fila += 1

    fila += 2

    # ── SECCIÓN: TIEMPOS DE PREPARACIÓN (LOCAL / PAQUETERÍA) ─────────────
    # Mismo criterio que el tablero: ALMACEN = Paquetería (meta <5h),
    # todos los demás = Local (meta <3h). Colores de marca Luqross.
    horas_mes = [h for h in db_fetch("SELECT * FROM horas") if h.get("fecha") and h["fecha"][:4].isdigit()
                 and int(h["fecha"][:4]) == anio and int(h["fecha"][5:7]) == mes
                 and h.get("minutos_prep") is not None]
    local_h_mes = [h for h in horas_mes if (h.get("colaborador") or "").upper() != "ALMACEN"]
    paq_h_mes   = [h for h in horas_mes if (h.get("colaborador") or "").upper() == "ALMACEN"]

    def _stats_prep(rows):
        if not rows:
            return {"n": 0, "pct": None, "prom_min": None}
        ok = sum(1 for h in rows if h.get("efic_prep") is not None and h["efic_prep"] >= 100)
        pct = round((ok/len(rows))*100, 1)
        prom_min = round(sum(h["minutos_prep"] for h in rows)/len(rows), 1)
        return {"n": len(rows), "pct": pct, "prom_min": prom_min}

    def _mins_hms(mins):
        if mins is None: return "—"
        h, m = int(mins)//60, int(mins) % 60
        return f"{h:02d}:{m:02d}:00"

    st_local = _stats_prep(local_h_mes)
    st_paq   = _stats_prep(paq_h_mes)

    ws.merge_cells(f"A{fila}:H{fila}")
    cell = ws.cell(fila, 1, f"TIEMPOS DE PREPARACIÓN — {nombre_mes.upper()} {anio}")
    aplicar_estilo(cell, fill=PatternFill("solid", fgColor="05070a"),
                   font=Font(color="FCDB07", bold=True, size=12, name="Calibri"),
                   alignment=Alignment(horizontal="center", vertical="center"),
                   border=Border(left=Side(style="thin", color="888888"), right=Side(style="thin", color="888888"),
                                  top=Side(style="thin", color="888888"), bottom=Side(style="thin", color="888888")))
    ws.row_dimensions[fila].height = 22
    fila += 1

    headers_prep = ["Entrega","Objetivo","Entregas evaluadas","Tiempo promedio","Cumplimiento %"]
    for col, h in enumerate(headers_prep, 1):
        cell = ws.cell(fila, col, h)
        aplicar_estilo(cell, **estilo_header("1D9BD7", "ffffff"))
        ws.column_dimensions[get_column_letter(col)].width = max(ws.column_dimensions[get_column_letter(col)].width or 0, len(h)+4)
    ws.row_dimensions[fila].height = 18
    fila += 1

    for etiqueta, objetivo, st in [("LOCAL", "Menos de 3h", st_local), ("PAQUETERÍA", "Menos de 5h", st_paq)]:
        vals = [etiqueta, objetivo, st["n"], _mins_hms(st["prom_min"]),
                f"{st['pct']}%" if st["pct"] is not None else "—"]
        for col, v in enumerate(vals, 1):
            cell = ws.cell(fila, col, v)
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = Border(left=Side(style="thin", color="cccccc"), right=Side(style="thin", color="cccccc"),
                                  top=Side(style="thin", color="cccccc"), bottom=Side(style="thin", color="cccccc"))
            if col == 1:
                cell.font = Font(bold=True, color="FFFFFF", name="Calibri")
                cell.fill = PatternFill("solid", fgColor="1D9BD7")
            if col == 5 and st["pct"] is not None:
                cell.fill = PatternFill("solid", fgColor=color_pct(st["pct"]))
                cell.font = Font(bold=True, color="FFFFFF", name="Calibri")
        fila += 1

    fila += 2

    # ── SECCIÓN 2: DETALLE DÍA A DÍA ─────────────────────────────────────
    ws.merge_cells(f"A{fila}:H{fila}")
    cell = ws.cell(fila, 1, f"DETALLE DÍA A DÍA — {nombre_mes.upper()} {anio}")
    aplicar_estilo(cell, **estilo_header("1e3a5f", "93c5fd", bold=True, size=12))
    ws.row_dimensions[fila].height = 22
    fila += 1

    for colab in colaboradores:
        evals_colab = sorted([e for e in evals if e["colaborador"] == colab["nombre"]], key=lambda x: x["dia"])
        if not evals_colab: continue

        # Header colaborador
        ws.merge_cells(f"A{fila}:H{fila}")
        cell = ws.cell(fila, 1, f"{colab['nombre']} — {', '.join(colab.get('puestos') or [])}")
        aplicar_estilo(cell, **estilo_header("0f4c81", "e0f2fe", bold=True, size=11))
        ws.row_dimensions[fila].height = 20
        fila += 1

        # Solo las actividades activas actuales del colaborador (acorde a su
        # puesto vigente); las desactivadas no aparecen en este desglose.
        actividades = list(colab.get("actividades", []) or [])

        # Header tabla: Actividad | Día 1 | Día 2 | ... | Promedio
        dias_eval = sorted(set(e["dia"] for e in evals_colab))
        headers = ["Actividad"] + [f"Día {d}" for d in dias_eval] + ["Promedio %"]
        for col, h in enumerate(headers, 1):
            cell = ws.cell(fila, col, h)
            aplicar_estilo(cell, **estilo_header("1e40af", "dbeafe"))
            ws.column_dimensions[get_column_letter(col)].width = max(
                ws.column_dimensions[get_column_letter(col)].width or 0,
                len(h) + 4
            )
        ws.column_dimensions["A"].width = 35
        ws.row_dimensions[fila].height = 16
        fila += 1

        # Filas por actividad
        for act in actividades:
            row_vals = [act]
            vals_act = []
            for dia in dias_eval:
                eval_dia = next((e for e in evals_colab if e["dia"] == dia), None)
                val = (eval_dia.get("calificaciones") or {}).get(act, "") if eval_dia else ""
                row_vals.append(val)
                if val != "": vals_act.append(val)
            prom_act = round(sum(vals_act)/len(vals_act)/5*100,1) if vals_act else 0
            row_vals.append(f"{prom_act}%" if vals_act else "—")

            for col, v in enumerate(row_vals, 1):
                cell = ws.cell(fila, col, v)
                cell.alignment = Alignment(horizontal="center", vertical="center")
                cell.border = Border(
                    left=Side(style="thin", color="dddddd"),
                    right=Side(style="thin", color="dddddd"),
                    top=Side(style="thin", color="dddddd"),
                    bottom=Side(style="thin", color="dddddd")
                )
                if col == 1:
                    cell.alignment = Alignment(horizontal="left", vertical="center")
                    cell.font = Font(bold=True, size=9, name="Calibri")
                elif col == len(row_vals):  # Promedio
                    color = color_pct(prom_act)
                    cell.fill = PatternFill("solid", fgColor=color)
                    cell.font = Font(bold=True, color="FFFFFF", size=9, name="Calibri")
                elif v != "" and isinstance(v, (int, float)):
                    # Color por calificación
                    colors_cal = {5:"166534",4:"1a7a4a",3:"854d0e",2:"9a3412",1:"991b1b",0:"7f1d1d"}
                    bg = colors_cal.get(int(v), "374151")
                    cell.fill = PatternFill("solid", fgColor=bg)
                    cell.font = Font(bold=True, color="FFFFFF", size=9, name="Calibri")
            fila += 1

        # Fila de promedio diario
        row_prom = ["PROMEDIO DÍA %"]
        for dia in dias_eval:
            eval_dia = next((e for e in evals_colab if e["dia"] == dia), None)
            if eval_dia:
                row_prom.append(f"{eval_dia.get('pct',0):.0f}%")
            else:
                row_prom.append("—")
        prom_mes_colab = round(sum(e.get("pct",0) for e in evals_colab)/len(evals_colab),1)
        row_prom.append(f"{prom_mes_colab}%")
        for col, v in enumerate(row_prom, 1):
            cell = ws.cell(fila, col, v)
            aplicar_estilo(cell, **estilo_header("0f766e", "ccfbf1"))
            if col > 1:
                try:
                    pct_val = float(v.replace("%",""))
                    color = color_pct(pct_val)
                    cell.fill = PatternFill("solid", fgColor=color)
                    cell.font = Font(bold=True, color="FFFFFF", name="Calibri")
                except: pass
        fila += 2

    # Guardar en buffer
    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)

    nombre_archivo = f"Evaluaciones_LUQROSS_{nombre_mes}_{anio}.xlsx"
    return StreamingResponse(
        buffer,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={nombre_archivo}"}
    )

# ── API checklists digitales (F-CLA-xxx) ────────────────────────────────────
@app.post("/api/checklist/{codigo}")
def generar_checklist(codigo: str, body: dict, request: Request):
    schema = CHECKLISTS_SCHEMA.get(codigo)
    if not schema:
        raise HTTPException(404, "Ese formato no existe.")
    usuario_act = usuario_actual(request)
    try:
        db_exec("INSERT INTO checklists_registro (codigo, usuario, datos, creado) VALUES (%s,%s,%s,%s)",
                (codigo, usuario_act.get("nombre"), json.dumps(body),
                 datetime.now().strftime("%d/%m/%Y %H:%M")))
    except Exception as ex:
        print(f"⚠ Error guardando checklist {codigo}: {ex}")
    buffer = generar_checklist_pdf(codigo, schema, body, usuario_act.get("nombre"))
    nombre_archivo = f"{codigo}_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf"
    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{nombre_archivo}"'},
    )

@app.get("/api/evaluaciones/{nombre}/{anio}/{mes}")
def get_eval_mes(nombre:str,anio:int,mes:int):
    rows = db_fetch("SELECT * FROM evaluaciones WHERE colaborador=%s AND anio=%s AND mes=%s",
                    (nombre, anio, mes))
    for r in rows:
        if isinstance(r.get("calificaciones"), str):
            r["calificaciones"] = json.loads(r["calificaciones"])
    return rows

# ── Importar Excel masivo (una pestaña por colaborador) ────────────────────
@app.post("/api/importar-excel")
async def importar_excel(file: UploadFile = File(...)):
    import pandas as pd
    try:
        xls = pd.ExcelFile(file.file, engine="openpyxl")
        colaboradores = db_fetch("SELECT nombre, puesto, actividades, actividades_inactivas, activo FROM colaboradores")
        for c in colaboradores:
            if isinstance(c.get("actividades"), str):
                c["actividades"] = json.loads(c["actividades"])
            c["puestos"] = parse_lista_json(c.get("puesto"))
        resumen = []
        errores = []

        for sheet_name in xls.sheet_names:
            # Buscar colaborador cuyo nombre coincida con la pestaña (flexible)
            colab_match = None
            sheet_upper = sheet_name.strip().upper()
            for c in colaboradores:
                if c["nombre"].upper() in sheet_upper or sheet_upper in c["nombre"].upper():
                    colab_match = c
                    break
            # Si no hay match exacto buscar por primer nombre/apellido
            if not colab_match:
                for c in colaboradores:
                    partes = c["nombre"].upper().split()
                    if any(p in sheet_upper for p in partes if len(p) > 3):
                        colab_match = c
                        break

            if not colab_match:
                errores.append(f"Pestaña '{sheet_name}': no se encontró colaborador.")
                continue

            try:
                df = pd.read_excel(xls, sheet_name=sheet_name, header=None)

                # Detectar filas clave buscando AÑO, MES, DIA, ACTIVIDAD
                fila_anio = fila_mes = fila_dia = fila_act = None
                for i, row in df.iterrows():
                    val = str(row.iloc[0]).strip().upper()
                    if "AÑO" in val or "ANO" in val:   fila_anio = i
                    elif "MES" in val:                  fila_mes  = i
                    elif "DIA" in val or "DÍA" in val: fila_dia  = i
                    elif "ACTIVIDAD" in val:            fila_act  = i

                if fila_dia is None or fila_act is None:
                    errores.append(f"Pestaña '{sheet_name}': no se encontró estructura DIA/ACTIVIDAD.")
                    continue

                # Leer año y mes
                anio_row = df.iloc[fila_anio] if fila_anio is not None else None
                mes_row  = df.iloc[fila_mes]  if fila_mes  is not None else None
                dia_row  = df.iloc[fila_dia]

                # Columnas de datos (desde columna 1 en adelante)
                dias_registrados = 0
                for col_idx in range(1, len(dia_row)):
                    try:
                        dia_val = dia_row.iloc[col_idx]
                        if pd.isna(dia_val): continue
                        dia = int(float(str(dia_val)))
                        if dia < 1 or dia > 31: continue

                        anio = int(float(str(anio_row.iloc[col_idx]))) if anio_row is not None and not pd.isna(anio_row.iloc[col_idx]) else datetime.now().year
                        mes  = int(float(str(mes_row.iloc[col_idx])))  if mes_row  is not None and not pd.isna(mes_row.iloc[col_idx])  else datetime.now().month

                        # Leer calificaciones por actividad
                        calificaciones = {}
                        for act_idx in range(fila_act + 1, len(df)):
                            act_nombre = str(df.iloc[act_idx, 0]).strip().upper()
                            if not act_nombre or act_nombre == "NAN" or act_nombre == "TOTAL": continue
                            cal_val = df.iloc[act_idx, col_idx]
                            if pd.isna(cal_val): continue
                            try:
                                cal = int(float(str(cal_val)))
                                if 0 <= cal <= 5:
                                    calificaciones[act_nombre] = cal
                            except: continue

                        if not calificaciones: continue

                        # Calcular promedio y pct (ponderado según el puesto)
                        puesto_match = (colab_match.get("puestos") or [""])[0]
                        promedio = round(promedio_ponderado(calificaciones, puesto_match), 2)
                        pct = round((promedio/5)*100, 1)

                        # Guardar en BD (upsert)
                        db_exec("""INSERT INTO evaluaciones (colaborador,anio,mes,dia,calificaciones,promedio,pct,guardado)
                                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                                   ON CONFLICT (colaborador,anio,mes,dia)
                                   DO UPDATE SET calificaciones=%s,promedio=%s,pct=%s,guardado=%s""",
                                (colab_match["nombre"], anio, mes, dia,
                                 json.dumps(calificaciones), promedio, pct, datetime.now().strftime("%d/%m/%Y %H:%M"),
                                 json.dumps(calificaciones), promedio, pct, datetime.now().strftime("%d/%m/%Y %H:%M")))
                        dias_registrados += 1
                    except: continue

                resumen.append({
                    "pestaña": sheet_name,
                    "colaborador": colab_match["nombre"],
                    "dias": dias_registrados
                })

            except Exception as e:
                errores.append(f"Pestaña '{sheet_name}': error al leer — {str(e)}")
                continue

        return {
            "status": "success",
            "resumen": resumen,
            "errores": errores,
            "total_colaboradores": len(resumen),
            "message": f"Importación completada: {len(resumen)} colaboradores, {sum(r['dias'] for r in resumen)} días registrados."
        }
    except Exception as e:
        return {"status": "error", "message": str(e)}

# ── API incidencias ────────────────────────────────────────────────────────
@app.post("/api/incidencia")
def guardar_inc(i:Incidencia):
    colabs = [c.strip() for c in i.colaboradores if c and c.strip()]
    if not colabs:
        raise HTTPException(status_code=400, detail="Selecciona al menos un colaborador.")
    tipo_final = i.tipo_personalizado.strip() if i.tipo == "Otro" and i.tipo_personalizado else i.tipo

    # Si mandan una fecha (YYYY-MM-DD, de un <input type="date">) se usa esa,
    # para poder registrar incidencias de días anteriores que se pasaron por
    # alto; si no, se usa el momento actual. La hora siempre es la de ahora.
    hora_actual = datetime.now().strftime("%H:%M")
    fecha_final = datetime.now().strftime("%d/%m/%Y")
    if i.fecha:
        try:
            fecha_final = datetime.strptime(i.fecha.strip(), "%Y-%m-%d").strftime("%d/%m/%Y")
        except ValueError:
            pass
    fecha_hora = f"{fecha_final} {hora_actual}"

    r = db_exec("""INSERT INTO incidencias (fecha,colaborador,tipo,responsable,ingresado_por,observaciones,estatus)
                   VALUES (%s,%s,%s,%s,%s,%s,'Abierta') RETURNING id""",
                (fecha_hora, json.dumps(colabs), tipo_final,
                 i.responsable, i.ingresado_por, i.observaciones))
    return {"ok":True, "id": r["id"] if r else 0}

@app.post("/api/incidencia/{inc_id}/foto")
async def subir_foto_incidencia(inc_id: int, file: UploadFile = File(...)):
    contenido = await file.read()
    tipo = file.content_type or "image/jpeg"
    foto_url = f"/foto-incidencia/{inc_id}"
    db_exec("UPDATE incidencias SET foto=%s, foto_data=%s, foto_tipo=%s WHERE id=%s",
            (foto_url, psycopg2.Binary(contenido), tipo, inc_id))
    return {"ok": True, "foto": foto_url}

@app.get("/foto-incidencia/{inc_id}")
def foto_incidencia(inc_id: int):
    r = db_fetch("SELECT foto_data, foto_tipo FROM incidencias WHERE id=%s", (inc_id,))
    if not r or not r[0].get("foto_data"):
        raise HTTPException(status_code=404, detail="Sin foto")
    return Response(content=bytes(r[0]["foto_data"]), media_type=r[0].get("foto_tipo") or "image/jpeg")

@app.patch("/api/incidencia/{inc_id}/resolver")
def resolver_inc(inc_id:int, body:dict={}):
    db_exec("""UPDATE incidencias SET estatus='Resuelta', solucion=%s, resuelto_por=%s, fecha_resolucion=%s
               WHERE id=%s""",
            (body.get("solucion","").strip(), body.get("resuelto_por","").strip(),
             datetime.now().strftime("%d/%m/%Y %H:%M"), inc_id))
    return {"ok":True}

# ── API horas ──────────────────────────────────────────────────────────────
@app.post("/api/horas")
def guardar_horas(h:RegistroHoras):
    minutos_prep=None
    try:
        inicio=h.horas.get("Hora de Conocimiento de Ruta","")
        fin=h.horas.get("Hora de Término de Preparación","")
        if inicio and fin:
            hi=list(map(int,inicio.split(":")))
            hf=list(map(int,fin.split(":")))
            minutos_prep=(hf[0]*60+hf[1])-(hi[0]*60+hi[1])
    except: pass

    minutos_ruta=None
    try:
        sal=h.horas.get("Hora de Salida","")
        reg=h.horas.get("Hora de Llegada (Comida)","")
        if sal and reg:
            hs=list(map(int,sal.split(":")))
            hr=list(map(int,reg.split(":")))
            minutos_ruta=(hr[0]*60+hr[1])-(hs[0]*60+hs[1])
    except: pass

    meta = META_LOCAL if h.tipo_ruta == "Ruta Local" else META_PAQ
    efic_prep = round((meta / minutos_prep) * 100, 1) if minutos_prep and minutos_prep > 0 else None
    nivel_prep = None
    if efic_prep is not None:
        nivel_prep = "Óptimo" if efic_prep >= 100 else ("Aceptable" if efic_prep >= 80 else "Por mejorar")

    METAS_HORA = {
        "Hora de Conocimiento de Ruta":"09:40","Hora de Entrega de Etiquetas":"09:55",
        "Hora de Término de Preparación":"10:40","Hora de Entrega de Papeles":"11:00","Hora de Salida":"12:10",
    }
    cumplimientos = {}
    for act, meta_hora in METAS_HORA.items():
        val = h.horas.get(act, "")
        if val:
            try:
                hv=list(map(int,val.split(":"))); hm=list(map(int,meta_hora.split(":")))
                cumplimientos[act]={"hora_real":val,"meta":meta_hora,"cumple":(hv[0]*60+hv[1])<=(hm[0]*60+hm[1])}
            except: pass

    db_exec("""INSERT INTO horas (colaborador,fecha,tipo_ruta,destino,horas,minutos_prep,minutos_ruta,
               meta_prep,efic_prep,nivel_prep,cumplimientos,guardado)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (colaborador,fecha)
               DO UPDATE SET tipo_ruta=%s,destino=%s,horas=%s,minutos_prep=%s,minutos_ruta=%s,
               meta_prep=%s,efic_prep=%s,nivel_prep=%s,cumplimientos=%s,guardado=%s""",
            (h.colaborador, h.fecha, h.tipo_ruta, h.destino, json.dumps(h.horas),
             minutos_prep, minutos_ruta, meta, efic_prep, nivel_prep,
             json.dumps(cumplimientos), datetime.now().strftime("%d/%m/%Y %H:%M"),
             h.tipo_ruta, h.destino, json.dumps(h.horas), minutos_prep, minutos_ruta,
             meta, efic_prep, nivel_prep, json.dumps(cumplimientos), datetime.now().strftime("%d/%m/%Y %H:%M")))
    return {"ok": True, "minutos_prep": minutos_prep, "efic_prep": efic_prep, "nivel_prep": nivel_prep}

@app.patch("/api/horas/regreso")
def actualizar_regreso(body: dict):
    colaborador  = body.get("colaborador","").strip()
    fecha        = body.get("fecha","").strip()
    hora_regreso = body.get("hora_regreso","").strip()
    rows = db_fetch("SELECT * FROM horas WHERE colaborador=%s AND fecha=%s", (colaborador, fecha))
    if not rows:
        raise HTTPException(400, "No se encontró el registro.")
    row = rows[0]
    horas_dict = row["horas"] if isinstance(row["horas"], dict) else json.loads(row["horas"])
    horas_dict["Hora de Llegada (Comida)"] = hora_regreso
    minutos_ruta = None
    try:
        sal = horas_dict.get("Hora de Salida","")
        if sal:
            hs=list(map(int,sal.split(":"))); hr=list(map(int,hora_regreso.split(":")))
            minutos_ruta=(hr[0]*60+hr[1])-(hs[0]*60+hs[1])
    except: pass
    db_exec("UPDATE horas SET horas=%s, minutos_ruta=%s WHERE colaborador=%s AND fecha=%s",
            (json.dumps(horas_dict), minutos_ruta, colaborador, fecha))
    return {"ok": True}

@app.post("/api/tiempo")
def guardar_tiempo(t:Tiempo):
    meta=META_LOCAL if t.tipo_ruta=="Ruta Local" else META_PAQ
    eficiencia=round((meta/t.minutos)*100,1) if t.minutos>0 else 0
    nivel="Óptimo" if eficiencia>=100 else ("Aceptable" if eficiencia>=80 else "Por mejorar")
    db_exec("""INSERT INTO tiempos (fecha,colaborador,tipo_ruta,modelo_tarea,minutos,meta_minutos,eficiencia,nivel,observaciones)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (datetime.now().strftime("%d/%m/%Y %H:%M"), t.colaborador, t.tipo_ruta,
             t.modelo_tarea, t.minutos, meta, eficiencia, nivel, t.observaciones))
    return {"ok":True,"eficiencia":eficiencia,"nivel":nivel}

# ── Página principal ───────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
def pagina(request: Request):
    usuario_act = usuario_actual(request)
    es_admin = bool(usuario_act.get("es_admin"))

    colaboradores = db_fetch("SELECT nombre, puesto, actividades, actividades_inactivas, activo FROM colaboradores ORDER BY nombre")
    for c in colaboradores:
        if isinstance(c.get("actividades"), str):
            c["actividades"] = json.loads(c["actividades"])
        if isinstance(c.get("actividades_inactivas"), str):
            c["actividades_inactivas"] = json.loads(c["actividades_inactivas"])
        if c.get("actividades_inactivas") is None:
            c["actividades_inactivas"] = []
        c["puestos"] = parse_lista_json(c.get("puesto"))
        if c.get("activo") is None:
            c["activo"] = True
    # Un usuario de equipo (Supervisor de Piso, Analista, etc.) solo ve a los
    # colaboradores que tiene a su cargo — todo lo demás en esta página se
    # construye a partir de esta lista, así que el filtro se aplica una sola
    # vez aquí y se refleja en tarjetas, calendario, selector de evaluación, etc.
    colaboradores = filtrar_por_equipo(usuario_act, colaboradores)
    nombres_permitidos = set(c["nombre"] for c in colaboradores)
    colaboradores_activos = [c for c in colaboradores if c.get("activo")]
    colaboradores_inactivos = [c for c in colaboradores if not c.get("activo")]

    evaluaciones = db_fetch("SELECT * FROM evaluaciones ORDER BY anio,mes,dia")
    for e in evaluaciones:
        if isinstance(e.get("calificaciones"), str):
            e["calificaciones"] = json.loads(e["calificaciones"])
    if not es_admin:
        evaluaciones = [e for e in evaluaciones if e.get("colaborador") in nombres_permitidos]

    incidencias = db_fetch("SELECT id, fecha, colaborador, tipo, responsable, ingresado_por, observaciones, estatus, solucion, resuelto_por, fecha_resolucion, foto FROM incidencias ORDER BY id DESC")
    for inc in incidencias:
        inc["colaboradores"] = parse_colabs(inc.get("colaborador"))
        a, m = fecha_anio_mes(inc.get("fecha"))
        inc["anio"], inc["mes"] = a, m
    if not es_admin:
        incidencias = [i for i in incidencias if any(n in nombres_permitidos for n in i["colaboradores"])]

    tiempos = db_fetch("SELECT * FROM tiempos ORDER BY id DESC")
    if not es_admin:
        tiempos = [t for t in tiempos if t.get("colaborador") in nombres_permitidos]

    horas = db_fetch("SELECT * FROM horas ORDER BY fecha DESC")
    for h in horas:
        if isinstance(h.get("horas"), str):
            h["horas"] = json.loads(h["horas"])
        if isinstance(h.get("cumplimientos"), str):
            h["cumplimientos"] = json.loads(h["cumplimientos"])
        try:
            h["anio"], h["mes"] = int(h["fecha"][:4]), int(h["fecha"][5:7])
        except Exception:
            h["anio"], h["mes"] = None, None
    if not es_admin:
        horas = [h for h in horas if h.get("colaborador") in nombres_permitidos]

    # Lista de usuarios con acceso a la app, para el apartado Configuración
    # (solo se consulta y se muestra a un administrador).
    usuarios_list = []
    if es_admin:
        usuarios_list = db_fetch("SELECT id, nombre, usuario, rol, puestos_equipo, activo FROM usuarios ORDER BY nombre")
        for ur in usuarios_list:
            if isinstance(ur.get("puestos_equipo"), str):
                ur["puestos_equipo"] = parse_lista_json(ur["puestos_equipo"])
            elif ur.get("puestos_equipo") is None:
                ur["puestos_equipo"] = []

    logo_html=f'''<div class="relative mr-4 shrink-0">
      <div class="absolute inset-0 rounded-full blur-xl opacity-40" style="background:radial-gradient(circle,#1D9BD7 0%,transparent 70%)"></div>
      <img src="/static/{LOGO_FILE}" alt="LUQROSS" class="relative w-24 h-auto object-contain block select-none drop-shadow-[0_0_14px_rgba(29,155,215,0.35)]">
    </div>''' if os.path.exists(f"static/{LOGO_FILE}") else ""
    icono_badge_html=f'<img src="/static/{ICONO_FILE}" alt="" class="w-5 h-5 rounded-full shrink-0">' if os.path.exists(f"static/{ICONO_FILE}") else "✓"

    # ── Acceso según el usuario con sesión (ver apartado Configuración) ─────
    # Todo lo que sigue usa comillas triples para no pelearse con las comillas
    # simples/dobles que ya trae cada fragmento de HTML/JS.
    rol_label_actual = "Administrador" if es_admin else "Encargado de equipo"
    link_respaldo_html = f'''<a href="/api/backup" title="Descarga un respaldo completo de todos tus datos (colaboradores, evaluaciones, incidencias, horas)" class="text-[10px] text-gray-500 hover:text-yellow-500 font-bold uppercase transition-colors border border-gray-800 rounded-lg px-3 py-1.5 whitespace-nowrap">💾 Respaldo</a>''' if es_admin else ""
    btn_configuracion_html = f'''<button onclick="switchTab('configuracion')" id="btn-configuracion" class="tab-btn">CONFIGURACIÓN</button>''' if es_admin else ""
    ver_inactivos_btn_html = f'''<button onclick="document.getElementById('box-inactivos').classList.toggle('hidden')" class="text-[10px] text-gray-500 hover:text-yellow-500 font-bold uppercase transition-colors">Ver inactivos ({len(colaboradores_inactivos)})</button>''' if es_admin else ""
    btn_agregar_colab_html = '''<button onclick="abrirAgregarColab()" class="bg-yellow-500 hover:bg-yellow-400 text-gray-950 font-black px-5 py-2 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors">+ Agregar Colaborador</button>''' if es_admin else ""
    box_inactivos_html = f'''
  <div id="box-inactivos" class="hidden bg-gray-900/20 border border-gray-800 rounded-xl p-4 space-y-2">
    <p class="text-[10px] text-gray-500 uppercase font-bold">Colaboradores desactivados — su historial se conserva; reactívalos si fue un error o vuelven a trabajar contigo.</p>
    {''.join([f"""
    <div class="flex items-center justify-between bg-gray-950/40 rounded-lg px-3 py-2">
      <span class="text-xs text-gray-400 uppercase">{c["nombre"]}</span>
      <button onclick="reactivarColab('{js_str(c["nombre"])}')" class="text-[10px] font-bold text-emerald-400 hover:text-emerald-300 underline">Reactivar</button>
    </div>""" for c in colaboradores_inactivos]) or '<p class="text-[10px] text-gray-600">No hay colaboradores desactivados.</p>'}
  </div>''' if es_admin else ""

    def acciones_colab_html(c):
        if not es_admin:
            return ""
        return f'''<div class="flex gap-2">
            <button onclick="event.stopPropagation();abrirEditarColab('{js_str(c['nombre'])}')" class="text-gray-500 hover:text-yellow-400 transition-colors font-bold text-xs" title="Editar">✎</button>
            <button onclick="event.stopPropagation();eliminarColab('{js_str(c['nombre'])}')" class="text-gray-700 hover:text-rose-400 transition-colors font-bold text-sm" title="Desactivar">✕</button>
          </div>'''

    # ── Apartado CONFIGURACIÓN → Usuarios (solo administradores) ────────────
    def acciones_usuario_html(u):
        btn_editar = f'''<button onclick="abrirEditarUsuario('{js_str(u['usuario'])}')" class="text-gray-500 hover:text-yellow-400 transition-colors font-bold text-xs mr-2" title="Editar">✎</button>'''
        if u.get('activo'):
            btn_estado = f'''<button onclick="desactivarUsuario('{js_str(u['usuario'])}')" class="text-gray-700 hover:text-rose-400 transition-colors font-bold text-sm" title="Desactivar">✕</button>'''
        else:
            btn_estado = f'''<button onclick="reactivarUsuario('{js_str(u['usuario'])}')" class="text-[10px] font-bold text-emerald-400 hover:text-emerald-300 underline">Reactivar</button>'''
        return btn_editar + btn_estado

    tab_configuracion_html = ""
    if es_admin:
        filas_usuarios = "".join([f'''
        <tr class="border-b border-gray-800/50 hover:bg-gray-900/40 transition-colors">
          <td class="px-4 py-2.5 text-xs text-white font-bold">{u['nombre']}</td>
          <td class="px-4 py-2.5 text-xs text-gray-400">{u['usuario']}</td>
          <td class="px-4 py-2.5 text-[10px] uppercase font-bold {"text-yellow-400" if u['rol']=="admin" else "text-blue-400"}">{"Administrador" if u['rol']=="admin" else "Encargado de equipo"}</td>
          <td class="px-4 py-2.5 text-[10px] text-gray-400">{", ".join(u.get('puestos_equipo') or []) or "—"}</td>
          <td class="px-4 py-2.5 text-[10px] font-bold uppercase {"text-emerald-400" if u['activo'] else "text-gray-600"}">{"Activo" if u['activo'] else "Inactivo"}</td>
          <td class="px-4 py-2.5 text-right whitespace-nowrap">{acciones_usuario_html(u)}</td>
        </tr>''' for u in usuarios_list]) or '<tr><td colspan="6" class="p-5 text-center text-xs text-gray-500">No hay usuarios registrados.</td></tr>'

        puestos_chk_usuario = "".join([
            f'<label class="flex items-center gap-2 text-[11px] text-gray-300 hover:text-white cursor-pointer"><input type="checkbox" class="usr-puesto-chk accent-yellow-500" value="{t}"> {icono_puesto_html(t, 18)} {t}</label>'
            for t in TIPOS_PUESTO if t != "Otro"
        ])

        tab_configuracion_html = f'''
<div id="tab-configuracion" class="tab-content hidden space-y-4">
  <div class="flex justify-between items-center">
    <h3 class="text-xs font-bold text-gray-400 font-custom uppercase">Usuarios con acceso a la app ({len(usuarios_list)})</h3>
    <button onclick="abrirAgregarUsuario()" class="bg-yellow-500 hover:bg-yellow-400 text-gray-950 font-black px-5 py-2 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors">+ Agregar Usuario</button>
  </div>
  <p class="text-[10px] text-gray-600">Un <span class="text-yellow-500 font-bold">Administrador</span> ve y edita todo. Un <span class="text-blue-400 font-bold">Encargado de equipo</span> solo captura evaluaciones y ve tarjetas/Excel de los colaboradores cuyo puesto marques abajo como "a su cargo".</p>
  <div class="bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl overflow-hidden shadow-2xl">
    <table class="w-full text-left border-collapse">
      <thead>
        <tr class="bg-gray-950 text-[10px] text-gray-400 uppercase font-bold border-b border-gray-800">
          <th class="px-4 py-2.5">Nombre</th>
          <th class="px-4 py-2.5">Usuario</th>
          <th class="px-4 py-2.5">Rol</th>
          <th class="px-4 py-2.5">Equipo a cargo</th>
          <th class="px-4 py-2.5">Estado</th>
          <th class="px-4 py-2.5"></th>
        </tr>
      </thead>
      <tbody>{filas_usuarios}</tbody>
    </table>
  </div>
</div>

<!-- MODAL agregar/editar usuario -->
<div id="modal-usuario" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-lg space-y-4 my-4">
    <div class="flex justify-between"><h3 id="modal-usuario-titulo" class="text-xs font-bold text-yellow-500 font-custom uppercase">Agregar Usuario</h3><button onclick="document.getElementById('modal-usuario').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold">✕</button></div>
    <div class="space-y-3">
      <input type="hidden" id="usr-editando" value="">
      <div><label class="lbl">Nombre Completo</label><input id="usr-nombre" class="field" placeholder="Ej. Sebastián Durán"></div>
      <div><label class="lbl">Usuario (para iniciar sesión)</label><input id="usr-usuario" class="field" placeholder="Ej. sebastian"></div>
      <div><label class="lbl" id="usr-pass-lbl">Contraseña</label><input id="usr-password" type="text" class="field" placeholder="Mínimo 4 caracteres"></div>
      <div>
        <label class="lbl">Rol</label>
        <select id="usr-rol" class="field" onchange="toggleUsrPuestosBox()">
          <option value="equipo">Encargado de equipo (solo su equipo)</option>
          <option value="admin">Administrador (acceso total)</option>
        </select>
      </div>
      <div id="usr-puestos-box">
        <label class="lbl">Puestos a su cargo (qué colaboradores puede ver/evaluar)</label>
        <div class="field" style="display:flex;flex-direction:column;gap:6px;">
          {puestos_chk_usuario}
        </div>
      </div>
      <button id="btn-guardar-usuario" onclick="guardarUsuario()" class="w-full bg-yellow-500 hover:bg-yellow-400 text-gray-950 font-black py-2.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors">Agregar Usuario</button>
      <div id="res-usuario" class="hidden p-2 text-center text-xs font-bold rounded-xl"></div>
    </div>
  </div>
</div>'''

    # ── Apartado CHECKLISTS (visible para todos los que tienen sesión) ──────
    tab_checklists_html = f'''
<div id="tab-checklists" class="tab-content hidden space-y-4">
  <div class="bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-5 shadow-2xl">
    <h3 class="text-xs font-bold text-emerald-400 font-custom uppercase mb-1">Checklists y formatos del almacén</h3>
    <p class="text-[10px] text-gray-500">Llénalos desde tu celular o tablet, parado en el almacén. Al terminar se genera el PDF — con la misma tabla y el mismo formato que el Excel oficial — listo para mandar por correo. La app no lo envía, tú lo mandas, igual que con el F-CLA-021.</p>
  </div>
  <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
    {"".join([f"""
    <button onclick="abrirChecklist('{codigo}')" class="text-left bg-gray-900/30 border border-gray-800 rounded-2xl p-5 shadow hover:border-yellow-500/40 hover:bg-gray-900/50 transition-all duration-200 group">
      <p class="text-[9px] text-yellow-500/70 font-bold uppercase tracking-wider">{codigo}</p>
      <p class="text-sm font-black text-white group-hover:text-yellow-400 transition-colors mt-1">{s['nombre']}</p>
      <p class="text-[9px] text-gray-500 mt-2 uppercase font-bold">Llenar →</p>
    </button>""" for codigo, s in CHECKLISTS_SCHEMA.items()])}
  </div>
</div>

<!-- MODAL checklist dinámico -->
<div id="modal-checklist" class="hidden fixed inset-0 z-50 bg-gray-950/95 backdrop-blur-sm flex items-start justify-center p-0 sm:p-4 overflow-y-auto">
  <div class="bg-gray-900 sm:border sm:border-gray-800 sm:rounded-2xl p-4 sm:p-6 w-full sm:max-w-2xl min-h-screen sm:min-h-0 space-y-4">
    <div class="flex justify-between items-start sticky top-0 bg-gray-900 pb-2 z-10 border-b border-gray-800">
      <div>
        <p id="checklist-codigo-label" class="text-[9px] text-yellow-500/70 font-bold uppercase tracking-wider"></p>
        <h3 id="checklist-titulo" class="text-sm font-bold text-white font-custom uppercase"></h3>
      </div>
      <button onclick="document.getElementById('modal-checklist').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold text-xl leading-none p-2">✕</button>
    </div>
    <div id="checklist-form-body" class="space-y-4"></div>
    <div class="sticky bottom-0 bg-gray-900 pt-3 border-t border-gray-800 flex flex-col gap-2">
      <button id="btn-generar-checklist" onclick="enviarChecklist()" class="w-full bg-yellow-500 hover:bg-yellow-400 text-gray-950 font-black py-3.5 rounded-xl text-sm uppercase font-custom tracking-wider transition-colors">Generar documento</button>
      <p class="text-[9px] text-gray-600 text-center">Se descarga un PDF — ábrelo y mándalo por correo a quien corresponda.</p>
      <div id="res-checklist" class="hidden p-2 text-center text-xs font-bold rounded-xl"></div>
    </div>
  </div>
</div>'''

    # "_activos": para registrar cosas NUEVAS (evaluación, incidencia, horas) — solo colaboradores activos.
    # "_todos": para filtros/análisis histórico — incluye también a los desactivados, para no perder su historial.
    opts_colab_activos="".join([f'<option value="{c["nombre"]}">{c["nombre"]}</option>' for c in colaboradores_activos])
    opts_colab_todos="".join([f'<option value="{c["nombre"]}">{c["nombre"]}</option>' for c in colaboradores])
    opts_colab_chk="".join([f'<label class="flex items-center gap-2 text-[11px] text-gray-300 hover:text-white cursor-pointer"><input type="checkbox" class="inc-colab-chk accent-rose-500" value="{c["nombre"]}"> {c["nombre"]}</label>' for c in colaboradores_activos]) or '<p class="text-[10px] text-gray-600">No hay colaboradores activos.</p>'

    # KPI cards globales
    total_eval=len(set((e["colaborador"],e["anio"],e["mes"]) for e in evaluaciones))
    inc_abiertas=sum(1 for i in incidencias if i["estatus"]=="Abierta" and i.get("anio")==datetime.now().year and i.get("mes")==datetime.now().month)
    pct_optimos=round(sum(1 for t in tiempos if t["nivel"]=="Óptimo")/len(tiempos)*100,1) if tiempos else 0
    prom_global=round(sum(e["pct"] for e in evaluaciones)/len(evaluaciones),1) if evaluaciones else 0

    # Cumplimiento de tiempos de preparación desde Registro de Horas
    horas_con_prep = [h for h in horas if h.get("minutos_prep") is not None]
    total_h = len(horas_con_prep)
    en_meta = sum(1 for h in horas_con_prep if h.get("efic_prep") is not None and h["efic_prep"] >= 100)
    pct_cumplimiento_prep = round((en_meta / total_h) * 100, 1) if total_h > 0 else None

    # ALMACEN = Paquetería, todos los demás = Local
    local_h = [h for h in horas_con_prep if h.get("colaborador","").upper() != "ALMACEN"]
    paq_h   = [h for h in horas_con_prep if h.get("colaborador","").upper() == "ALMACEN"]
    local_ok = sum(1 for h in local_h if h.get("efic_prep") is not None and h["efic_prep"] >= 100)
    paq_ok   = sum(1 for h in paq_h   if h.get("efic_prep") is not None and h["efic_prep"] >= 100)
    pct_local = round((local_ok/len(local_h))*100,1) if local_h else None
    pct_paq   = round((paq_ok/len(paq_h))*100,1)    if paq_h   else None

    # Promedios de tiempo real
    def mins_a_hms(mins):
        if mins is None: return "—"
        h = int(mins)//60; m = int(mins)%60; s = 0
        return f"{h:02d}:{m:02d}:00"

    avg_local_mins = round(sum(h["minutos_prep"] for h in local_h)/len(local_h),1) if local_h else None
    avg_paq_mins   = round(sum(h["minutos_prep"] for h in paq_h)/len(paq_h),1)     if paq_h   else None
    avg_local_str  = mins_a_hms(avg_local_mins)
    avg_paq_str    = mins_a_hms(avg_paq_mins)

    # Meses disponibles para el selector de "Meta Preparación"
    _MESES_ES_PREP = ["Enero","Febrero","Marzo","Abril","Mayo","Junio","Julio","Agosto","Septiembre","Octubre","Noviembre","Diciembre"]
    opts_mes_prep = "".join([f'<option value="{anio}-{mes}">{_MESES_ES_PREP[mes-1]} {anio}</option>'
                              for anio,mes in sorted(set((h["anio"],h["mes"]) for h in horas_con_prep if h.get("anio") and h.get("mes")), reverse=True)]) \
                    or '<option>Sin datos</option>'

    color_prep = ('text-emerald-400' if pct_cumplimiento_prep and pct_cumplimiento_prep>=80
                  else 'text-yellow-400' if pct_cumplimiento_prep and pct_cumplimiento_prep>=60
                  else 'text-rose-400')

    # Color por fila
    def color_pct(p):
        if p is None: return "text-gray-400", "bg-gray-800"
        if p >= 100: return "text-emerald-400", "bg-emerald-500"
        if p >= 80:  return "text-yellow-400",  "bg-yellow-500"
        return "text-rose-400", "bg-rose-500"

    cl_local, bg_local = color_pct(pct_local)
    cl_paq,   bg_paq   = color_pct(pct_paq)

    # Filas incidencias
    col_tipo={"Falta":"text-rose-400","Retardo":"text-orange-400","Permiso":"text-blue-400",
              "Accidente":"text-purple-400","Conducta":"text-pink-400",
              "Material Sucio":"text-amber-400","Material Incompleto":"text-yellow-400",
              "Mal Etiquetado":"text-cyan-400"}
    filas_inc=""
    if not incidencias:
        filas_inc='<tr><td colspan="7" class="p-5 text-center text-xs text-gray-500">No hay incidencias registradas.</td></tr>'
    else:
        for inc in reversed(incidencias):
            nombres_inc=", ".join(inc.get("colaboradores") or [])
            ct=col_tipo.get(inc["tipo"],"text-gray-400")
            est_badge=('bg-emerald-500/10 text-emerald-400 border-emerald-500/20' if inc["estatus"]=="Resuelta"
                       else 'bg-rose-500/10 text-rose-400 border-rose-500/20')
            btn=f'<button onclick="abrirModalResolver({inc["id"]})" class="text-[9px] font-bold text-emerald-400 hover:text-emerald-300 underline transition-colors">✓ Resolver</button>' if inc["estatus"]=="Abierta" else ""
            solucion_html=""
            if inc.get("solucion"):
                solucion_html=f'<div class="mt-1 text-[9px] text-emerald-300/70 italic max-w-[120px] truncate" title="{inc["solucion"]}">💬 {inc["solucion"][:40]}...</div>' if len(inc.get("solucion",""))>40 else f'<div class="mt-1 text-[9px] text-emerald-300/70 italic">💬 {inc["solucion"]}</div>'
            foto_html=""
            if inc.get("foto"):
                foto_html=f'<img src="{inc["foto"]}" onclick="verFotoInc(\'{inc["foto"]}\')" onerror="this.outerHTML=\'<span class=&quot;text-gray-700 text-[10px]&quot;>—</span>\'" class="w-10 h-10 object-cover rounded-lg border border-gray-700 cursor-pointer hover:scale-110 transition-transform shadow" title="Ver foto">'
            else:
                foto_html='<span class="text-gray-700 text-[10px]">—</span>'
            filas_inc+=f"""<tr class="border-b border-gray-800 hover:bg-gray-900/30 text-xs transition-colors" data-ingresado="{inc.get('ingresado_por','')}">
                <td class="px-3 py-2.5 font-mono text-gray-400 text-[10px]">{inc['fecha']}</td>
                <td class="px-3 py-2.5 font-bold text-white uppercase">{nombres_inc}</td>
                <td class="px-3 py-2.5 font-bold {ct}">{inc['tipo']}</td>
                <td class="px-3 py-2.5 text-gray-500 text-[10px]">{inc['responsable']}</td>
                <td class="px-3 py-2.5 text-gray-500 text-[10px] italic max-w-[150px] truncate">{inc.get('observaciones','')}</td>
                <td class="px-3 py-2.5 text-center">{foto_html}</td>
                <td class="px-3 py-2.5 text-center"><span class="text-[9px] font-bold px-2 py-0.5 rounded-full border {est_badge}">{inc['estatus']}</span><div class="mt-0.5">{btn}</div>{solucion_html}</td>
            </tr>"""

    # Filas tiempos
    filas_tiempos=""
    if not tiempos:
        filas_tiempos='<tr><td colspan="7" class="p-5 text-center text-xs text-gray-500">No hay tiempos registrados.</td></tr>'
    else:
        col_niv={"Óptimo":"text-emerald-400","Aceptable":"text-yellow-400","Por mejorar":"text-rose-400"}
        for t in reversed(tiempos):
            cn=col_niv.get(t["nivel"],"text-gray-400")
            pct=min(t["eficiencia"],100)
            bc="bg-emerald-500" if t["nivel"]=="Óptimo" else ("bg-yellow-500" if t["nivel"]=="Aceptable" else "bg-rose-500")
            filas_tiempos+=f"""<tr class="border-b border-gray-800 hover:bg-gray-900/30 text-xs">
                <td class="px-3 py-2.5 font-mono text-gray-400 text-[10px]">{t['fecha']}</td>
                <td class="px-3 py-2.5 font-bold text-white uppercase">{t['colaborador']}</td>
                <td class="px-3 py-2.5 text-blue-400">{t['tipo_ruta']}</td>
                <td class="px-3 py-2.5 text-gray-300 uppercase">{t['modelo_tarea']}</td>
                <td class="px-3 py-2.5 text-center font-bold text-white">{t['minutos']} <span class="text-gray-600 font-normal">/ {t['meta_minutos']} min</span></td>
                <td class="px-3 py-2.5 min-w-[110px]"><div class="flex items-center gap-2"><div class="flex-1 h-1.5 bg-gray-800 rounded-full"><div class="{bc} h-full rounded-full" style="width:{pct}%"></div></div><span class="font-black text-[11px] {cn}">{t['eficiencia']}%</span></div></td>
                <td class="px-3 py-2.5 font-bold {cn}">{t['nivel']}</td>
            </tr>"""

    # Filas horas
    filas_horas=""
    if not horas:
        filas_horas='<tr><td colspan="7" class="p-5 text-center text-xs text-gray-500">No hay registros de horas.</td></tr>'
    else:
        col_niv={"Óptimo":"text-emerald-400","Aceptable":"text-yellow-400","Por mejorar":"text-rose-400"}
        for h in reversed(horas[-80:]):
            prep   = f"{h.get('minutos_prep','—')} min" if h.get('minutos_prep') else "—"
            efic   = h.get('efic_prep')
            nivel  = h.get('nivel_prep','')
            cn     = col_niv.get(nivel,'text-gray-400')
            efic_str = f"{efic}%" if efic is not None else "—"
            pct_bar  = min(efic, 130) if efic else 0
            bc = "bg-emerald-500" if nivel=="Óptimo" else ("bg-yellow-500" if nivel=="Aceptable" else "bg-rose-500")
            # Semáforo de cumplimiento
            cumps = h.get('cumplimientos', {})
            total_c = len(cumps)
            ok_c    = sum(1 for v in cumps.values() if v.get('cumple'))
            sem = (f'<span class="text-emerald-400 font-black">{ok_c}/{total_c} ✓</span>'
                   if ok_c == total_c else
                   f'<span class="text-rose-400 font-black">{ok_c}/{total_c}</span>')
            tipo_badge = ('bg-blue-500/10 text-blue-400 border-blue-500/20' if h.get('tipo_ruta')=='Ruta Local'
                          else 'bg-purple-500/10 text-purple-400 border-purple-500/20')
            h_safe = json.dumps(h).replace("'", "\\'")
            tiene_regreso = h.get('horas',{}).get('Hora de Llegada (Comida)','')
            btn_regreso = f"""<button onclick="event.stopPropagation();abrirModalRegreso('{h['colaborador']}','{h['fecha']}')"
                class="text-[9px] font-bold text-amber-400 hover:text-amber-300 border border-amber-500/30 hover:border-amber-400 px-2 py-0.5 rounded-lg transition-colors whitespace-nowrap">
                {'✓ ' + tiene_regreso if tiene_regreso else '+ Regreso'}
            </button>"""
            filas_horas+=f"""<tr class="border-b border-gray-800 hover:bg-gray-900/30 text-xs cursor-pointer transition-colors" onclick='verHoras({json.dumps(h)})'>
                <td class="px-3 py-2.5 font-mono text-gray-400 text-[10px]">{h['fecha']}</td>
                <td class="px-3 py-2.5 font-bold text-white uppercase text-[10px]">{h['colaborador']}</td>
                <td class="px-3 py-2.5"><span class="text-[9px] font-bold px-2 py-0.5 rounded-full border {tipo_badge}">{h.get('tipo_ruta','—')}</span></td>
                <td class="px-3 py-2.5 text-gray-400 text-[10px]">{h.get('destino','—')}</td>
                <td class="px-3 py-2.5 font-bold text-center text-white">{prep}</td>
                <td class="px-3 py-2.5 min-w-[100px]">
                  {'<div class="flex items-center gap-1.5"><div class="flex-1 h-1.5 bg-gray-800 rounded-full"><div class="' + bc + ' h-full rounded-full" style="width:' + str(min(pct_bar,100)) + '%"></div></div><span class="font-black text-[10px] ' + cn + '">' + efic_str + '</span></div>' if efic else '<span class="text-gray-600">—</span>'}
                </td>
                <td class="px-3 py-2.5 text-center text-[11px]">{sem}</td>
                <td class="px-3 py-2.5 text-center">{btn_regreso}</td>
            </tr>"""

    # JSON para JS
    colabs_json=json.dumps(colaboradores)
    evals_json =json.dumps(evaluaciones)
    MESES_ES = ["Enero","Febrero","Marzo","Abril","Mayo","Junio","Julio","Agosto","Septiembre","Octubre","Noviembre","Diciembre"]

    html=f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>LUQROSS | Almacen Evaluaciones</title>
        <link rel="icon" type="image/png" href="/static/icono_evaluacion.png">
<script src="https://cdn.tailwindcss.com"></script>
<script>
// Paleta oficial de marca Luqross (del logo): negro, azul, amarillo y rojo.
// Esto remplaza los tonos genéricos de Tailwind por los colores reales de
// marca en TODA la página, sin tener que tocar cada clase una por una.
tailwind.config = {{
  theme: {{
    extend: {{
      colors: {{
        yellow: {{50:'#fffdf0',100:'#fffadc',200:'#fef4b3',300:'#fdec7c',400:'#fde235',500:'#FCDB07',600:'#d2b603',700:'#a48e02',800:'#766601',900:'#4d4301',950:'#292300'}},
        rose:   {{50:'#fdf2f2',100:'#fbe0e1',200:'#f6bbbe',300:'#ef8a8e',400:'#e74b51',500:'#E11E26',600:'#b8191f',700:'#901318',800:'#680e11',900:'#44090b',950:'#240506'}},
        blue:   {{50:'#f2f9fd',100:'#e0f2fb',200:'#bce3f6',300:'#8acfef',400:'#4bb5e7',500:'#1D9BD7',600:'#187fb0',700:'#13638a',800:'#0d4763',900:'#092f40',950:'#051922'}},
      }}
    }}
  }}
}};
</script>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/html2canvas/1.4.1/html2canvas.min.js"></script>
<style>
@font-face{{font-family:'MiFuenteCustom';src:url('/static/{FONT_FILE}') format('truetype');}}
.font-custom{{font-family:'MiFuenteCustom',sans-serif;letter-spacing:.05em;}}
body{{background:radial-gradient(circle at top,#0d1a26 0%,#070f16 55%, #05070a 100%) fixed;}}
input[type=range]{{accent-color:#FCDB07;}}
.tab-btn{{padding:.625rem .875rem;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;transition:all .2s;font-family:'MiFuenteCustom',sans-serif;color:#9ca3af;}}
.tab-btn:hover{{color:#e5e7eb;}}
.tab-btn.active{{border-bottom:2px solid #FCDB07;color:#FCDB07;font-weight:700;}}
.field{{width:100%;background:#030712;border:1px solid #1f2937;border-radius:.75rem;padding:.5rem .75rem;font-size:.75rem;color:#fff;outline:none;transition:border-color .2s;}}
.field:focus{{border-color:#FCDB07;}}
.lbl{{display:block;font-size:.625rem;color:#6b7280;text-transform:uppercase;font-weight:700;margin-bottom:.25rem;}}
.cal-cell{{min-width:38px;text-align:center;font-size:10px;border:1px solid #1f2937;padding:2px;}}
.score-badge-0{{background:#7f1d1d;color:#fca5a5;}}
.score-badge-1{{background:#7c2d12;color:#fdba74;}}
.score-badge-2{{background:#713f12;color:#fde68a;}}
.score-badge-3{{background:#1e3a5f;color:#93c5fd;}}
.score-badge-4{{background:#14532d;color:#86efac;}}
.score-badge-5{{background:#064e3b;color:#6ee7b7;}}
</style>
</head>
<body class="text-gray-100 min-h-screen flex flex-col items-center px-2 py-3 pb-16">

<!-- MODAL tarjetas equipo completo -->
<div id="modal-equipo" class="hidden fixed inset-0 z-50 bg-gray-950/95 backdrop-blur-sm flex items-start justify-center p-4 overflow-y-auto">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-5xl my-4 space-y-4">
    <div class="flex justify-between items-center flex-wrap gap-3">
      <h3 class="text-sm font-bold text-yellow-500 font-custom uppercase">Desempeño del Equipo</h3>
      <div class="flex items-center gap-3">
        <select id="equipo-mes-selector" onchange="renderTarjetasEquipo()" class="bg-gray-950 border border-gray-700 text-white text-xs rounded-lg px-3 py-1.5 outline-none focus:border-yellow-500">
          {"".join([f'<option value="{anio}-{mes}">{MESES_ES[mes-1]} {anio}</option>' for anio,mes in sorted(set((e["anio"],e["mes"]) for e in evaluaciones), reverse=True)] if evaluaciones else ['<option>Sin datos</option>'])}
        </select>
        <button onclick="document.getElementById('modal-equipo').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold text-xl">✕</button>
      </div>
    </div>
    <div id="equipo-tarjetas-container" class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4"></div>
  </div>
</div>

<!-- MODAL actualizar hora de regreso -->
<div id="modal-regreso" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-sm space-y-4">
    <div class="flex justify-between items-center">
      <h3 class="text-xs font-bold text-amber-400 font-custom uppercase">Registrar Hora de Regreso</h3>
      <button onclick="document.getElementById('modal-regreso').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold">✕</button>
    </div>
    <input type="hidden" id="regreso-colaborador">
    <input type="hidden" id="regreso-fecha">
    <div class="bg-gray-950/60 border border-gray-800 rounded-xl p-3 text-xs text-gray-400 space-y-1">
      <p><span class="text-gray-500">Operador:</span> <span id="regreso-nombre-display" class="font-bold text-white uppercase"></span></p>
      <p><span class="text-gray-500">Fecha:</span> <span id="regreso-fecha-display" class="font-mono text-yellow-500"></span></p>
    </div>
    <div>
      <label class="lbl">Hora de Llegada / Regreso</label>
      <input id="regreso-hora" type="time" class="field font-mono text-lg text-center font-bold">
    </div>
    <div class="flex gap-3">
      <button onclick="document.getElementById('modal-regreso').classList.add('hidden')" class="flex-1 bg-gray-800 hover:bg-gray-700 text-gray-300 font-bold py-2.5 rounded-xl text-xs uppercase font-custom transition-colors">Cancelar</button>
      <button onclick="guardarRegreso()" class="flex-1 bg-amber-500 hover:bg-amber-400 text-gray-950 font-black py-2.5 rounded-xl text-xs uppercase font-custom transition-colors">Guardar</button>
    </div>
    <div id="res-regreso" class="hidden p-2 text-center text-xs font-bold rounded-xl"></div>
  </div>
</div>

<!-- MODAL detalle horas -->
<div id="modal-horas" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-sm space-y-3">
    <div class="flex justify-between"><h3 class="text-xs font-bold text-yellow-500 font-custom uppercase">Registro de Horas</h3><button onclick="document.getElementById('modal-horas').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold">✕</button></div>
    <div id="modal-horas-body"></div>
  </div>
</div>

<!-- MODAL resolución de incidencia -->
<!-- MODAL desglose tiempo preparación -->
<div id="modal-prep" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-lg space-y-4">
    <div class="flex justify-between items-center">
      <h3 class="text-sm font-bold text-amber-400 font-custom uppercase">Tiempo de Preparación</h3>
      <button onclick="document.getElementById('modal-prep').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold text-xl">✕</button>
    </div>
    <p id="prep-modal-label" class="text-[10px] text-gray-500 uppercase font-bold">Registros del mes seleccionado</p>
    <table class="w-full border-collapse text-sm">
      <thead>
        <tr class="bg-gray-800 text-[10px] text-gray-400 uppercase font-bold tracking-wide">
          <th class="px-4 py-3 text-left">Entrega</th>
          <th class="px-4 py-3 text-center">Objetivo</th>
          <th class="px-4 py-3 text-center">Tiempo Media</th>
          <th class="px-4 py-3 text-center">Rutas</th>
          <th class="px-4 py-3 text-center">Puntaje</th>
        </tr>
      </thead>
      <tbody>
        <tr class="border-b border-gray-800">
          <td class="px-4 py-3 font-bold text-white">LOCAL</td>
          <td class="px-4 py-3 text-center text-gray-400 text-xs">&lt; 3h</td>
          <td id="prep-avg-local" class="px-4 py-3 text-center font-mono font-bold text-blue-300">{avg_local_str}</td>
          <td id="prep-rutas-local" class="px-4 py-3 text-center text-[11px] text-gray-400">{local_ok}/{len(local_h)}</td>
          <td class="px-4 py-3 text-center">
            <span id="prep-badge-local" class="font-black text-sm px-3 py-1 rounded-lg {bg_local} text-white">{f'{pct_local}%' if pct_local is not None else '—'}</span>
          </td>
        </tr>
        <tr>
          <td class="px-4 py-3 font-bold text-white">PAQUETERÍA</td>
          <td class="px-4 py-3 text-center text-gray-400 text-xs">&lt; 5h</td>
          <td id="prep-avg-paq" class="px-4 py-3 text-center font-mono font-bold text-purple-300">{avg_paq_str}</td>
          <td id="prep-rutas-paq" class="px-4 py-3 text-center text-[11px] text-gray-400">{paq_ok}/{len(paq_h)}</td>
          <td class="px-4 py-3 text-center">
            <span id="prep-badge-paq" class="font-black text-sm px-3 py-1 rounded-lg {bg_paq} text-white">{f'{pct_paq}%' if pct_paq is not None else '—'}</span>
          </td>
        </tr>
      </tbody>
    </table>
    <div class="bg-gray-800/50 rounded-xl p-3 text-[10px] text-gray-400 space-y-1">
      <p>• <span class="font-bold text-white">LOCAL</span> — todos los operadores excepto ALMACEN. Meta: menos de 3h.</p>
      <p>• <span class="font-bold text-white">PAQUETERÍA</span> — solo ALMACEN. Meta: menos de 5h.</p>
      <p>• Tiempo medido desde <span class="text-yellow-400">Conocimiento de Ruta</span> hasta <span class="text-yellow-400">Término de Preparación</span>.</p>
    </div>
  </div>
</div>

<div id="modal-resolver" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-md space-y-4">
    <div class="flex justify-between items-center">
      <h3 class="text-xs font-bold text-emerald-400 font-custom uppercase">Registrar Solución</h3>
      <button onclick="document.getElementById('modal-resolver').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold">✕</button>
    </div>
    <input type="hidden" id="resolver-inc-id">
    <div>
      <label class="lbl">Resuelto por</label>
      <select id="resolver-por" class="field">
        <option value="">-- Selecciona --</option>
        <option>NALLELI GUAJARDO</option>
        <option>SEBASTIAN YAEL</option>
        <option>LESLY</option>
        <option>IRMA</option>
        <option>DIEGO</option>
        <option>VICTOR</option>
      </select>
    </div>
    <div>
      <label class="lbl">Descripción de la Solución</label>
      <textarea id="resolver-solucion" rows="4" class="field resize-none" placeholder="Describe cómo se resolvió la incidencia..."></textarea>
    </div>
    <div class="flex gap-3">
      <button onclick="document.getElementById('modal-resolver').classList.add('hidden')" class="flex-1 bg-gray-800 hover:bg-gray-700 text-gray-300 font-bold py-2.5 rounded-xl text-xs uppercase font-custom transition-colors">Cancelar</button>
      <button onclick="confirmarResolucion()" class="flex-1 bg-emerald-600 hover:bg-emerald-500 text-white font-black py-2.5 rounded-xl text-xs uppercase font-custom transition-colors">Marcar como Resuelta</button>
    </div>
    <div id="res-resolver" class="hidden p-2 text-center text-xs font-bold rounded-xl"></div>
  </div>
</div>

<!-- MODAL foto incidencia -->
<div id="modal-foto-inc" class="hidden fixed inset-0 z-50 bg-gray-950/95 backdrop-blur-sm flex items-center justify-center p-4" onclick="document.getElementById('modal-foto-inc').classList.add('hidden')">
  <div class="relative max-w-2xl w-full">
    <img id="modal-foto-inc-img" src="" class="w-full rounded-2xl border border-gray-700 shadow-2xl max-h-[80vh] object-contain">
    <button class="absolute top-3 right-3 bg-gray-900/80 text-white font-black w-8 h-8 rounded-full flex items-center justify-center hover:bg-rose-500 transition-colors text-sm">✕</button>
  </div>
</div>

<!-- MODAL historial calificaciones colaborador -->
<div id="modal-historial" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-2xl space-y-4 my-4">
    <div class="flex justify-between items-start">
      <div class="flex items-center gap-4">
        <div>
          <img id="mh-foto" src="" onerror="this.style.display='none';document.getElementById('mh-init').style.display='flex'"
            class="w-20 h-20 rounded-xl object-cover border-2 border-yellow-500/40 shadow">
          <div id="mh-init" class="w-20 h-20 rounded-xl bg-yellow-500/10 border-2 border-yellow-500/30 items-center justify-center text-yellow-500 font-black text-2xl hidden"></div>
        </div>
        <div>
          <h3 id="mh-nombre" class="text-sm font-black text-white font-custom uppercase"></h3>
          <p id="mh-puesto" class="text-[10px] text-gray-500 uppercase font-bold"></p>
          <p class="text-[9px] text-yellow-500/70 mt-0.5">Historial de Evaluaciones</p>
        </div>
      </div>
      <button onclick="document.getElementById('modal-historial').classList.add('hidden')"
        class="text-gray-500 hover:text-white font-bold text-lg">✕</button>
    </div>

    <!-- Resumen global -->
    <div class="grid grid-cols-3 gap-3" id="mh-resumen"></div>

    <!-- Tabla por mes -->
    <div class="border border-gray-800 rounded-xl overflow-hidden">
      <table class="w-full text-left border-collapse">
        <thead>
          <tr class="bg-gray-950 text-[10px] text-gray-400 uppercase font-bold border-b border-gray-800">
            <th class="px-4 py-2.5">Mes</th>
            <th class="px-4 py-2.5 text-center">Días Eval.</th>
            <th class="px-4 py-2.5 text-center">Promedio</th>
            <th class="px-4 py-2.5">Mejor Actividad</th>
            <th class="px-4 py-2.5">Actividad a Mejorar</th>
          </tr>
        </thead>
        <tbody id="mh-tabla"></tbody>
      </table>
    </div>

    <!-- Mini gráfica de tendencia -->
    <div class="bg-gray-950/50 border border-gray-800 rounded-xl p-4 h-[200px]">
      <p class="text-[10px] font-bold text-yellow-500 uppercase mb-2 font-custom">Tendencia de Calificación</p>
      <div class="h-[160px]"><canvas id="mh-chart"></canvas></div>
    </div>
  </div>
</div>

<!-- MODAL tarjeta colaborador -->
<div id="modal-tarjeta" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-md space-y-3 my-4">
    <div class="flex justify-between"><h3 class="text-xs font-bold text-yellow-500 font-custom uppercase">Tarjeta de Evaluación</h3><button onclick="document.getElementById('modal-tarjeta').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold">✕</button></div>
    <div id="modal-tarjeta-body"></div>
  </div>
</div>

<!-- MODAL Modo Enfoque: evaluación diaria operador por operador, pantalla completa, pensado para tocar con el dedo -->
<div id="modal-enfoque" class="hidden fixed inset-0 z-50 bg-gray-950 flex flex-col">
  <div class="shrink-0 border-b border-gray-800 p-4 flex items-center justify-between gap-3">
    <div class="flex items-center gap-3 flex-1 min-w-0">
      <button onclick="cerrarModoEnfoque()" class="text-gray-500 hover:text-white font-bold text-xl leading-none p-2 shrink-0">✕</button>
      <div class="min-w-0">
        <p class="text-[9px] text-blue-400 uppercase font-bold tracking-wider">Modo Enfoque</p>
        <p id="enfoque-progreso" class="text-[10px] text-gray-500 truncate">Colaborador 1 de 1</p>
      </div>
    </div>
    <input type="date" id="enfoque-fecha" onchange="cambiarFechaEnfoque()" class="bg-gray-900 border border-gray-700 text-white text-xs rounded-lg px-2 py-2 outline-none focus:border-yellow-500 shrink-0">
  </div>
  <div id="enfoque-body" class="flex-1 overflow-y-auto p-4 space-y-4"></div>
  <div class="shrink-0 border-t border-gray-800 p-4 bg-gray-950 flex gap-3">
    <button onclick="enfoquePaso(-1)" id="enfoque-btn-atras" class="flex-1 bg-gray-800 hover:bg-gray-700 text-gray-300 font-black py-3.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors">← Anterior</button>
    <button onclick="enfoqueGuardarYSiguiente()" id="enfoque-btn-siguiente" class="flex-[2] bg-blue-600 hover:bg-blue-500 text-white font-black py-3.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors">Guardar y Siguiente →</button>
  </div>
</div>

<!-- MODAL agregar/editar colaborador -->
<div id="modal-colab" class="hidden fixed inset-0 z-50 bg-gray-950/90 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
  <div class="bg-gray-900 border border-gray-800 rounded-2xl p-6 w-full max-w-lg space-y-4 my-4">
    <div class="flex justify-between"><h3 id="modal-colab-titulo" class="text-xs font-bold text-yellow-500 font-custom uppercase">Agregar Colaborador</h3><button onclick="document.getElementById('modal-colab').classList.add('hidden')" class="text-gray-500 hover:text-white font-bold">✕</button></div>
    <div class="space-y-3">
      <input type="hidden" id="col-editando" value="">
      <div><label class="lbl">Nombre Completo</label><input id="col-nombre" class="field" placeholder="Ej. Juan Pérez"></div>
      <div>
        <label class="lbl">Tipo de Puesto (puedes marcar varios)</label>
        <div class="field" style="display:flex;flex-direction:column;gap:6px;">
          {"".join([f'<label class="flex items-center gap-2 text-[11px] text-gray-300 hover:text-white cursor-pointer"><input type="checkbox" class="col-puesto-chk accent-yellow-500" value="{t}" onchange="{"toggleTipoPuestoPersonalizado()" if t=="Otro" else ""}"> {icono_puesto_html(t, 18)} {t}</label>' for t in TIPOS_PUESTO])}
        </div>
      </div>
      <div id="col-puesto-custom-box" class="hidden">
        <label class="lbl">Especifica el puesto</label>
        <input id="col-puesto-custom" class="field" placeholder="Ej. Supervisor">
      </div>
      <div>
        <div class="flex items-center justify-between">
          <label class="lbl mb-0">Actividades a Evaluar</label>
          <div class="flex gap-1.5">
            <button type="button" onclick="cargarActividadesSugeridas()" title="Agrega las actividades oficiales del descriptivo de puesto (DP) para los puestos marcados arriba, sin borrar ni desmarcar lo que ya tengas" class="text-[9px] text-yellow-500 hover:text-yellow-300 font-bold uppercase border border-yellow-500/40 rounded-lg px-2 py-1 whitespace-nowrap">📋 Cargar del descriptivo</button>
            <button type="button" onclick="reemplazarActividadesSugeridas()" title="Borra TODAS las actividades actuales de la lista y las reemplaza solo por las oficiales del descriptivo de puesto" class="text-[9px] text-rose-400 hover:text-rose-300 font-bold uppercase border border-rose-500/40 rounded-lg px-2 py-1 whitespace-nowrap">🔄 Reemplazar con el descriptivo</button>
          </div>
        </div>
        <p class="text-[9px] text-gray-600 mb-1">Desmarca la casilla para dejar de evaluarla sin borrarla (puedes reactivarla cuando quieras); usa 🗑 solo si de verdad quieres eliminarla.</p>
        <div id="col-actividades-list" class="field resize-none" style="max-height:220px;overflow-y:auto;display:flex;flex-direction:column;gap:4px;"></div>
        <div class="flex gap-2 mt-2">
          <input id="col-actividad-nueva" class="field" style="flex:1;" placeholder="Agregar actividad personalizada..." onkeydown="if(event.key==='Enter'){{event.preventDefault();agregarColabActManual();}}">
          <button type="button" onclick="agregarColabActManual()" class="bg-gray-800 hover:bg-gray-700 text-yellow-500 font-black px-4 rounded-xl text-xs">+</button>
        </div>
      </div>
      <button id="btn-guardar-colab" onclick="guardarColab()" class="w-full bg-yellow-500 hover:bg-yellow-400 text-gray-950 font-black py-2.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors">Agregar Colaborador</button>
      <div id="res-colab" class="hidden p-2 text-center text-xs font-bold rounded-xl"></div>
    </div>
  </div>
</div>

<!-- HEADER -->
<div class="relative w-full max-w-[1600px] bg-gray-900/40 border border-gray-800 backdrop-blur-md rounded-2xl p-4 mb-4 shadow-2xl flex flex-col md:flex-row items-center justify-between gap-4 overflow-hidden">
  <div class="absolute top-0 left-0 right-0 h-[3px]" style="background:linear-gradient(90deg,#FCDB07 0%,#1D9BD7 50%,#E11E26 100%)"></div>
  <div class="flex items-center">{logo_html}
    <div>
      <h1 class="text-3xl font-black tracking-wider text-white font-custom">LUQROSS AUTOMOTRIZ</h1>
      <div class="inline-flex items-center gap-1.5 bg-blue-500/10 border border-blue-500/30 rounded-full pl-1 pr-2.5 py-0.5 mt-1.5">
        {icono_badge_html}
        <span class="text-[9px] text-blue-300 tracking-widest font-bold uppercase">Evaluación de Personal &amp; KPIs</span>
      </div>
    </div>
  </div>
  <div class="flex items-center gap-2 self-end">
    <div class="hidden md:flex flex-col items-end mr-1" title="Cuenta con la que iniciaste sesión">
      <span class="text-[10px] text-white font-bold leading-tight">{usuario_act.get('nombre','')}</span>
      <span class="text-[8px] text-gray-500 uppercase tracking-wider leading-tight">{rol_label_actual}</span>
    </div>
    {link_respaldo_html}
    <div class="flex border-b border-gray-800 bg-gray-950/20 rounded-t-xl px-2 gap-1 overflow-x-auto">
      <button onclick="switchTab('evaluacion')" id="btn-evaluacion" class="tab-btn">EVALUACIÓN DIARIA</button>
      <button onclick="switchTab('incidencias')" id="btn-incidencias" class="tab-btn">INCIDENCIAS</button>
      <button onclick="switchTab('kpi')" id="btn-kpi" class="tab-btn">KPIs</button>
      <button onclick="switchTab('horas')" id="btn-horas" class="tab-btn">REGISTRO DE HORAS</button>
      <button onclick="switchTab('colaboradores')" id="btn-colaboradores" class="tab-btn">COLABORADORES</button>
      <button onclick="switchTab('checklists')" id="btn-checklists" class="tab-btn">CHECKLISTS</button>
      {btn_configuracion_html}
    </div>
  </div>
</div>

<!-- KPI CARDS -->
<div class="w-full max-w-[1600px] grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">

  <!-- Promedio Global con selector de mes -->
  <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center shadow space-y-1">
    <p class="text-[9px] text-gray-500 uppercase font-bold tracking-wider">Promedio Global</p>
    <select id="kpi-mes-selector" onchange="actualizarPromedioGlobal()" class="w-full bg-gray-950 border border-gray-700 text-white text-[10px] rounded-lg px-2 py-1 outline-none focus:border-yellow-500 text-center">
      {"".join([f'<option value="{anio}-{mes}">{MESES_ES[mes-1]} {anio}</option>' for anio,mes in sorted(set((e["anio"],e["mes"]) for e in evaluaciones), reverse=True)] if evaluaciones else ['<option>Sin datos</option>'])}
    </select>
    <p id="kpi-prom-valor" class="text-2xl font-black {'text-emerald-400' if prom_global>=80 else 'text-yellow-400' if prom_global>=60 else 'text-rose-400'} font-custom">{prom_global}%</p>
    <p id="kpi-mes-label" class="text-[9px] text-gray-500">{MESES_ES[datetime.now().month-1]} {datetime.now().year}</p>
    <button onclick="descargarExcelEval()" class="w-full mt-1 bg-emerald-700 hover:bg-emerald-600 text-white font-black text-[9px] py-1.5 rounded-lg uppercase font-custom tracking-wide transition-colors">
      📥 Descargar Excel
    </button>
  </div>

  <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center shadow">
    <p class="text-[9px] text-rose-400 uppercase font-bold tracking-wider mb-1">Incidencias Abiertas</p>
    <p id="kpi-inc-abiertas" class="text-2xl font-black text-rose-400 font-custom">{inc_abiertas}</p>
    <p class="text-[9px] text-gray-600 mt-1">Del mes elegido en Promedio Global</p>
  </div>

  <div class="card p-4 text-center shadow cursor-pointer hover:bg-rose-900/20 transition-colors col-span-2 md:col-span-1" onclick="document.getElementById('modal-prep').classList.remove('hidden')">
    <p class="text-[9px] text-amber-400 uppercase font-bold tracking-wider mb-1">Meta Preparación <span class="text-[8px] text-gray-600">(clic para desglose)</span></p>
    <select id="prep-mes-selector" onclick="event.stopPropagation()" onchange="actualizarMetaPrep()" class="w-full bg-gray-950 border border-gray-700 text-white text-[10px] rounded-lg px-2 py-1 outline-none focus:border-yellow-500 text-center mb-1">
      {opts_mes_prep}
    </select>
    <p id="prep-pct-valor" class="text-2xl font-black {color_prep} font-custom">{f'{pct_cumplimiento_prep}%' if pct_cumplimiento_prep is not None else '—'}</p>
    <div class="flex justify-center gap-3 mt-1.5">
      <span class="text-[9px] text-gray-500">🚐 Local: <span id="prep-pct-local" class="font-bold text-blue-400">{f'{pct_local}%' if pct_local is not None else '—'}</span></span>
      <span class="text-[9px] text-gray-500">📦 Paq: <span id="prep-pct-paq" class="font-bold text-purple-400">{f'{pct_paq}%' if pct_paq is not None else '—'}</span></span>
    </div>
    <p class="text-[8px] text-gray-600 mt-1">Rutas en tiempo (3h local / 5h paq)</p>
  </div>

  <!-- Rutas Óptimas → abre tarjetas de colaboradores -->
  <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center shadow cursor-pointer hover:bg-gray-900/60 transition-colors" onclick="abrirTarjetasColaboradores()">
    <p class="text-[9px] text-emerald-400 uppercase font-bold tracking-wider mb-1">Desempeño del Equipo <span class="text-[8px] text-gray-600">(clic)</span></p>
    <p class="text-2xl font-black text-emerald-400 font-custom">{prom_global}%</p>
    <p class="text-[9px] text-gray-500 mt-1">Ver tarjetas individuales</p>
  </div>
</div>

<div class="w-full max-w-[1600px] space-y-4">

<!-- ══ TAB EVALUACIÓN DIARIA ══════════════════════════════════════════ -->
<div id="tab-evaluacion" class="tab-content hidden space-y-4">

  <!-- Modo Enfoque: evaluación diaria rápida, operador por operador, pensada para celular/tablet en el almacén -->
  <div class="bg-gradient-to-r from-blue-950/40 to-gray-900/20 border border-blue-500/30 backdrop-blur-sm rounded-2xl p-5 shadow-2xl flex flex-col md:flex-row md:items-center gap-4">
    <div class="flex-1">
      <h3 class="text-xs font-bold text-blue-300 font-custom uppercase mb-1">🎯 Modo Enfoque — Evaluación diaria rápida</h3>
      <p class="text-[10px] text-gray-400">Va mostrando a tus colaboradores uno por uno, con botones grandes para calificar cada actividad de hoy. Pensado para hacerlo parado, desde el celular o la tablet, sin estar sentado frente a una PC.</p>
    </div>
    <button onclick="abrirModoEnfoque()" class="bg-blue-600 hover:bg-blue-500 text-white font-black px-8 py-3.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors whitespace-nowrap shadow-md shrink-0">
      Empezar
    </button>
  </div>

  <!-- Importar Excel -->
  <div class="bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-5 shadow-2xl">
    <div class="flex flex-col md:flex-row md:items-center gap-4">
      <div class="flex-1">
        <h3 class="text-xs font-bold text-emerald-400 font-custom uppercase mb-1">Importar Excel Masivo</h3>
        <p class="text-[10px] text-gray-500">Sube el archivo con todas las pestañas (una por colaborador). El sistema detecta automáticamente el año, mes, días y calificaciones.</p>
      </div>
      <div class="flex flex-col sm:flex-row gap-3 items-start sm:items-center shrink-0">
        <input type="file" id="excel-import-file" accept=".xlsx,.xls" class="text-xs text-gray-400 bg-gray-950 border border-gray-800 rounded-xl p-2.5 w-full sm:w-auto">
        <button onclick="importarExcel()" class="bg-emerald-600 hover:bg-emerald-500 text-white font-black px-6 py-2.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors whitespace-nowrap shadow-md">
          Importar
        </button>
      </div>
    </div>
    <div id="res-import" class="hidden mt-4 space-y-2"></div>
  </div>

  <!-- Selector colaborador + mes -->
  <div class="bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-5 shadow-2xl">
    <div class="flex flex-col md:flex-row gap-4 items-center">
      <!-- Foto colaborador -->
      <div id="eval-foto-box" class="shrink-0 hidden">
        <div class="relative">
          <img id="eval-foto-img" src="" onerror="this.style.display='none';document.getElementById('eval-foto-init').style.display='flex'"
            class="w-20 h-20 rounded-2xl object-cover border-2 border-yellow-500/40 shadow-lg">
          <div id="eval-foto-init" class="w-20 h-20 rounded-2xl bg-yellow-500/10 border-2 border-yellow-500/30 items-center justify-center text-yellow-500 font-black text-3xl hidden"></div>
          <div id="eval-foto-badge" class="absolute -bottom-1 -right-1 bg-gray-900 border border-gray-700 rounded-full px-1.5 py-0.5 text-[8px] font-bold text-gray-400 uppercase"></div>
        </div>
      </div>
      <div class="flex-1 flex flex-col md:flex-row gap-3 items-end w-full">
        <div class="flex-1 w-full">
          <label class="lbl">Colaborador</label>
          <select id="eval-colab-sel" onchange="cargarCalendario(); actualizarFotoEval();" class="field">
            <option value="">-- Selecciona colaborador --</option>
            {opts_colab_activos}
          </select>
        </div>
        <div class="w-44">
          <label class="lbl">Mes</label>
          <input type="month" id="eval-mes" onchange="cargarCalendario()" class="field" value="{datetime.now().strftime('%Y-%m')}">
        </div>
        <button onclick="verTarjeta()" class="bg-yellow-500 hover:bg-yellow-400 text-gray-950 font-black px-5 py-2 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors whitespace-nowrap">Ver Tarjeta</button>
      </div>
    </div>
  </div>

  <!-- Calendario evaluación -->
  <div class="bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-5 shadow-2xl space-y-4">
    <div class="flex justify-between items-center border-b border-gray-800 pb-2">
      <h3 class="text-xs font-bold text-gray-400 font-custom uppercase">Matriz de Evaluación Diaria</h3>
      <div class="flex gap-2 flex-wrap items-center">
        <button onclick="seleccionarTodosDias()" class="text-[9px] px-2 py-1 rounded bg-gray-800/60 text-gray-300 border border-gray-700 hover:bg-gray-800 font-bold uppercase transition-colors">Todos</button>
        <button onclick="deseleccionarTodosDias()" class="text-[9px] px-2 py-1 rounded bg-gray-800/60 text-gray-300 border border-gray-700 hover:bg-gray-800 font-bold uppercase transition-colors">Ninguno</button>
        <button onclick="marcarSeleccionadosExcelente()" class="text-[9px] px-2 py-1 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 hover:bg-emerald-500/20 font-bold uppercase transition-colors">✓ Marcar seleccionados como Excelente (<span id="dias-sel-count">0</span>)</button>
        <span class="text-[9px] px-2 py-0.5 rounded score-badge-5 font-bold">5 Excelente</span>
        <span class="text-[9px] px-2 py-0.5 rounded score-badge-4 font-bold">4 Satisfactorio</span>
        <span class="text-[9px] px-2 py-0.5 rounded score-badge-3 font-bold">3 En observación</span>
        <span class="text-[9px] px-2 py-0.5 rounded score-badge-2 font-bold">2 Necesita mejora</span>
        <span class="text-[9px] px-2 py-0.5 rounded score-badge-1 font-bold">1 Insuficiente</span>
        <span class="text-[9px] px-2 py-0.5 rounded score-badge-0 font-bold">0 Crítico</span>
      </div>
    </div>
    <div id="cal-container" class="overflow-x-auto">
      <p class="text-xs text-gray-500 text-center py-8">Selecciona un colaborador y mes para ver la matriz.</p>
    </div>
    <div class="flex justify-end gap-3 pt-2 border-t border-gray-800">
      <button onclick="guardarEvaluacion()" id="btn-guardar-eval" class="hidden bg-yellow-500 hover:bg-yellow-400 text-gray-950 font-black px-8 py-2.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors shadow-md">Guardar Evaluación del Mes</button>
    </div>
    <div id="res-eval" class="hidden p-2.5 text-center text-xs font-bold rounded-xl"></div>
  </div>
</div>

<!-- ══ TAB INCIDENCIAS ════════════════════════════════════════════════ -->
<div id="tab-incidencias" class="tab-content hidden">
  <div class="grid grid-cols-1 lg:grid-cols-5 gap-4">
    <div class="lg:col-span-2 bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-6 shadow-2xl space-y-3">
      <h3 class="text-xs font-bold text-rose-400 border-b border-gray-800 pb-2 font-custom uppercase">Registrar Incidencia</h3>
      <div>
        <label class="lbl">Ingresado por</label>
        <select id="inc-ingresado-por" class="field">
          <option value="">-- Selecciona --</option>
          <option>NALLELI GUAJARDO</option>
          <option>SEBASTIAN YAEL</option>
          <option>LESLY</option>
          <option>IRMA</option>
          <option>DIEGO</option>
          <option>VICTOR</option>
        </select>
      </div>
      <div>
        <label class="lbl">Colaboradores Involucrados</label>
        <div id="inc-colab-box" class="field" style="max-height:140px;overflow-y:auto;display:flex;flex-direction:column;gap:6px;">{opts_colab_chk}</div>
      </div>
      <div>
        <label class="lbl">Tipo de Incidencia</label>
        <select id="inc-tipo" onchange="toggleTipoPersonalizado()" class="field">
          {"".join([f'<option>{t}</option>' for t in TIPOS_INC])}
        </select>
      </div>
      <div id="inc-tipo-custom-box" class="hidden">
        <label class="lbl">Especifica la incidencia</label>
        <input id="inc-tipo-custom" class="field" placeholder="Describe el tipo de incidencia...">
      </div>
      <div>
        <label class="lbl">Fecha de la Incidencia</label>
        <input id="inc-fecha" type="date" class="field" value="{datetime.now().strftime('%Y-%m-%d')}" max="{datetime.now().strftime('%Y-%m-%d')}">
        <p class="text-[9px] text-gray-600 mt-1">Por defecto es hoy — cámbiala si la incidencia pasó otro día y se te pasó registrarla.</p>
      </div>
      <div><label class="lbl">Responsable que Reporta</label><input id="inc-resp" class="field" placeholder="Nombre del supervisor"></div>
      <div><label class="lbl">Observaciones</label><textarea id="inc-obs" rows="3" class="field resize-none" placeholder="Describe la incidencia..."></textarea></div>
      <button onclick="guardarInc()" class="w-full bg-rose-500 hover:bg-rose-400 text-white font-black py-2.5 rounded-xl text-xs uppercase font-custom tracking-wider transition-colors">Registrar</button>

      <!-- Foto de evidencia -->
      <div class="border-t border-gray-800 pt-3 space-y-2">
        <p class="text-[10px] text-gray-500 uppercase font-bold">Foto de Evidencia (opcional)</p>
        <p class="text-[9px] text-gray-600">Puedes tomar la foto antes o después de registrar. Se asocia por ID de incidencia.</p>
        <div class="flex gap-2">
          <label class="flex-1 flex items-center justify-center gap-2 bg-gray-800 hover:bg-gray-700 border border-gray-700 hover:border-yellow-500/50 text-gray-300 hover:text-white font-bold py-2.5 rounded-xl text-xs uppercase font-custom cursor-pointer transition-colors">
            📷 Tomar / Subir Foto
            <input type="file" id="inc-foto-input" accept="image/*" capture="environment" class="hidden" onchange="previsualizarFotoInc(this)">
          </label>
        </div>
        <div id="inc-foto-preview" class="hidden">
          <img id="inc-foto-img" class="w-full rounded-xl border border-gray-700 max-h-40 object-cover">
          <button onclick="limpiarFotoInc()" class="mt-1 text-[10px] text-rose-400 hover:text-rose-300 font-bold">✕ Quitar foto</button>
        </div>
      </div>

      <div id="res-inc" class="hidden p-2 text-center text-xs font-bold rounded-xl"></div>
    </div>
    <div class="lg:col-span-3 bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-6 shadow-2xl space-y-3">
      <div class="border-b border-gray-800 pb-3 space-y-2">
        <div class="flex justify-between items-center flex-wrap gap-2">
          <h3 class="text-xs font-bold text-gray-400 font-custom uppercase">Historial de Incidencias</h3>
          <button onclick="limpiarFiltrosInc()" class="text-[9px] text-gray-500 hover:text-yellow-500 font-bold uppercase transition-colors">✕ Limpiar filtros</button>
        </div>
        <div class="grid grid-cols-2 md:grid-cols-4 gap-2">
          <div>
            <label class="lbl">Colaborador</label>
            <select id="filtro-inc-colab" onchange="filtrarInc()" class="bg-gray-950 border border-gray-800 text-white text-xs rounded-lg px-2 py-1.5 outline-none w-full focus:border-yellow-500">
              <option value="">-- Todos --</option>
              {opts_colab_todos}
            </select>
          </div>
          <div>
            <label class="lbl">Tipo</label>
            <select id="filtro-inc-tipo" onchange="filtrarInc()" class="bg-gray-950 border border-gray-800 text-white text-xs rounded-lg px-2 py-1.5 outline-none w-full focus:border-yellow-500">
              <option value="">-- Todos --</option>
              {"".join([f'<option>{t}</option>' for t in TIPOS_INC])}
            </select>
          </div>
          <div>
            <label class="lbl">Ingresado por</label>
            <select id="filtro-inc-ingresado" onchange="filtrarInc()" class="bg-gray-950 border border-gray-800 text-white text-xs rounded-lg px-2 py-1.5 outline-none w-full focus:border-yellow-500">
              <option value="">-- Todos --</option>
              <option>NALLELI GUAJARDO</option>
              <option>SEBASTIAN YAEL</option>
              <option>LESLY</option>
              <option>IRMA</option>
              <option>DIEGO</option>
              <option>VICTOR</option>
            </select>
          </div>
          <div>
            <label class="lbl">Estatus</label>
            <select id="filtro-inc-est" onchange="filtrarInc()" class="bg-gray-950 border border-gray-800 text-white text-xs rounded-lg px-2 py-1.5 outline-none w-full focus:border-yellow-500">
              <option value="">-- Todos --</option>
              <option>Abierta</option>
              <option>Resuelta</option>
            </select>
          </div>
        </div>
        <div>
          <label class="lbl">Buscar texto libre</label>
          <input id="filtro-inc-texto" oninput="filtrarInc()" type="text" placeholder="Buscar en observaciones, responsable, solución..." class="bg-gray-950 border border-gray-800 text-white text-xs rounded-lg px-3 py-1.5 outline-none w-full focus:border-yellow-500 transition-colors">
        </div>
        <div id="filtro-inc-contador" class="text-[9px] text-gray-600 font-bold"></div>
      </div>
      <div class="overflow-y-auto max-h-[440px] border border-gray-900 rounded-xl bg-gray-950/40">
        <table class="w-full text-left border-collapse">
          <thead><tr class="bg-gray-900/60 text-[10px] text-gray-400 border-b border-gray-800 uppercase font-bold tracking-wide sticky top-0 backdrop-blur">
            <th class="px-3 py-2">Fecha</th><th class="px-3 py-2">Colaborador</th><th class="px-3 py-2">Tipo</th>
            <th class="px-3 py-2">Responsable</th><th class="px-3 py-2">Observaciones</th><th class="px-3 py-2 text-center">Foto</th><th class="px-3 py-2 text-center">Estatus</th>
          </tr></thead>
          <tbody id="body-inc">{filas_inc}</tbody>
        </table>
      </div>
    </div>
  </div>
</div>

<!-- ══ TAB KPIs ════════════════════════════════════════════════════════ -->
<div id="tab-kpi" class="tab-content hidden space-y-4">

  <!-- Filtros con calendario interactivo -->
  <div class="bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-5 shadow-2xl">
    <div class="flex flex-col lg:flex-row gap-5 items-start">

      <!-- Calendario de meses -->
      <div class="shrink-0">
        <p class="lbl mb-2">Selecciona Mes</p>
        <div class="bg-gray-950/70 border border-gray-800 rounded-xl p-3 w-64">
          <!-- Navegador de año -->
          <div class="flex items-center justify-between mb-3">
            <button onclick="cambiarAnioKpi(-1)" class="text-gray-400 hover:text-yellow-500 font-black px-2 py-1 rounded-lg hover:bg-gray-800 transition-colors text-sm">‹</button>
            <span id="kpi-anio-display" class="text-sm font-black text-white font-custom">{datetime.now().year}</span>
            <button onclick="cambiarAnioKpi(1)" class="text-gray-400 hover:text-yellow-500 font-black px-2 py-1 rounded-lg hover:bg-gray-800 transition-colors text-sm">›</button>
          </div>
          <!-- Grid de meses -->
          <div class="grid grid-cols-3 gap-1.5" id="kpi-meses-grid">
            <!-- Se genera con JS -->
          </div>
        </div>
      </div>

      <!-- Separador -->
      <div class="hidden lg:block w-px bg-gray-800 self-stretch"></div>

      <!-- Filtro colaborador + resumen -->
      <div class="flex-1 space-y-3 w-full">
        <div>
          <label class="lbl">Colaborador</label>
          <select id="kpi-colab-sel" onchange="renderKpiCharts()" class="field">
            <option value="">-- Todos los colaboradores --</option>
            {opts_colab_todos}
          </select>
        </div>
        <!-- Chips de info del filtro activo -->
        <div class="flex gap-2 flex-wrap">
          <span class="text-[10px] bg-yellow-500/10 border border-yellow-500/20 text-yellow-500 px-3 py-1 rounded-full font-bold">
            📅 Mostrando: <span id="kpi-filtro-label">{datetime.now().strftime('%B %Y')}</span>
          </span>
          <button onclick="limpiarFiltroKpi()" class="text-[10px] bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-400 hover:text-white px-3 py-1 rounded-full font-bold transition-colors">
            Limpiar filtro
          </button>
          <button id="btn-descargar-kpi-img" onclick="descargarImagenKpi()" class="text-[10px] bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1 rounded-full font-bold transition-colors">
            📷 Descargar Imagen
          </button>
        </div>
      </div>
    </div>
  </div>

  <!-- Cards dinámicas del colaborador seleccionado -->
  <div id="kpi-cards-colab" class="hidden grid grid-cols-2 md:grid-cols-5 gap-3">
    <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center">
      <p class="text-[9px] text-gray-500 uppercase font-bold tracking-wider mb-1">Días Evaluados</p>
      <p id="kc-dias" class="text-2xl font-black text-yellow-500 font-custom">—</p>
    </div>
    <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center">
      <p class="text-[9px] text-gray-500 uppercase font-bold tracking-wider mb-1">Promedio del Mes</p>
      <p id="kc-prom" class="text-2xl font-black text-emerald-400 font-custom">—</p>
    </div>
    <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center">
      <p class="text-[9px] text-rose-400 uppercase font-bold tracking-wider mb-1">Incidencias</p>
      <p id="kc-inc" class="text-2xl font-black text-rose-400 font-custom">—</p>
    </div>
    <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center">
      <p class="text-[9px] text-amber-400 uppercase font-bold tracking-wider mb-1">Meta Preparación</p>
      <p id="kc-prep" class="text-2xl font-black text-amber-400 font-custom">—</p>
      <p id="kc-prep-sub" class="text-[9px] text-gray-600 mt-1">rutas en tiempo</p>
    </div>
    <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-4 text-center">
      <p class="text-[9px] text-blue-400 uppercase font-bold tracking-wider mb-1">Mejor Actividad</p>
      <p id="kc-mejor" class="text-xs font-black text-blue-400 font-custom leading-tight">—</p>
    </div>
  </div>

  <!-- Tendencia histórica (varios meses) del colaborador seleccionado -->
  <div id="kpi-tendencia-hist-box" class="hidden bg-gray-900/20 border border-gray-800/50 rounded-2xl p-5 shadow-xl flex flex-col">
    <p class="text-[11px] font-bold text-yellow-500 uppercase mb-1 font-custom">Tendencia Histórica — <span id="kpi-tendencia-hist-nombre"></span></p>
    <p class="text-[9px] text-gray-500 mb-3">Promedio global por mes (ya con la penalización de incidencias aplicada), todos los meses con evaluaciones guardadas.</p>
    <div class="h-[260px]"><canvas id="chartTendenciaHist"></canvas></div>
  </div>

  <!-- Gráficas -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    <div class="bg-gray-900/20 border border-gray-800/50 rounded-2xl p-5 shadow-xl flex flex-col">
      <p class="text-[11px] font-bold text-yellow-500 uppercase mb-3 font-custom">% Promedio por Colaborador</p>
      <div class="h-[300px]"><canvas id="chartEval"></canvas></div>
    </div>
    <div class="bg-gray-900/20 border border-gray-800/50 rounded-2xl p-5 shadow-xl flex flex-col">
      <p class="text-[11px] font-bold text-blue-400 uppercase mb-3 font-custom">Desglose por Categoría LUQROSS</p>
      <div class="h-[300px]"><canvas id="chartActividades"></canvas></div>
    </div>
  </div>
  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    <div class="bg-gray-900/20 border border-gray-800/50 rounded-2xl p-5 shadow-xl flex flex-col">
      <p class="text-[11px] font-bold text-rose-400 uppercase mb-3 font-custom">Incidencias por Colaborador</p>
      <div class="h-[260px]"><canvas id="chartInc"></canvas></div>
    </div>
    <div class="bg-gray-900/20 border border-gray-800/50 rounded-2xl p-5 shadow-xl flex flex-col">
      <p class="text-[11px] font-bold text-emerald-400 uppercase mb-3 font-custom">Tendencia Diaria del Mes</p>
      <div class="h-[260px]"><canvas id="chartTendencia"></canvas></div>
    </div>
  </div>
  <!-- Gráfica tiempos de preparación desde Registro de Horas -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    <div class="bg-gray-900/20 border border-gray-800/50 rounded-2xl p-5 shadow-xl flex flex-col">
      <p class="text-[11px] font-bold text-amber-400 uppercase mb-1 font-custom">Tiempo Promedio de Preparación (min)</p>
      <p class="text-[9px] text-gray-500 mb-3">Calculado automáticamente desde Registro de Horas · Meta: Ruta Local 180 min · Paquetería 300 min</p>
      <div class="h-[260px]"><canvas id="chartTiemposPrep"></canvas></div>
    </div>
    <div class="bg-gray-900/20 border border-gray-800/50 rounded-2xl p-5 shadow-xl flex flex-col">
      <p class="text-[11px] font-bold text-emerald-400 uppercase mb-1 font-custom">Eficiencia de Preparación %</p>
      <p class="text-[9px] text-gray-500 mb-3">Verde ≥ 100% · Amarillo ≥ 80% · Rojo &lt; 80%</p>
      <div class="h-[260px]"><canvas id="chartEficPrep"></canvas></div>
    </div>
  </div>
</div>

<!-- ══ TAB REGISTRO DE HORAS ══════════════════════════════════════════ -->
<div id="tab-horas" class="tab-content hidden">
  <div class="grid grid-cols-1 lg:grid-cols-5 gap-4">
    <div class="lg:col-span-2 bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-6 shadow-2xl space-y-3">
      <h3 class="text-xs font-bold text-blue-400 border-b border-gray-800 pb-2 font-custom uppercase">Registrar Horas del Día</h3>

      <div><label class="lbl">Operador</label>
        <select id="hr-colab" class="field">
          <option value="">-- Selecciona --</option>
          {opts_colab_activos}
          <option>ALMACEN</option>
        </select>
      </div>

      <div><label class="lbl">Fecha</label>
        <input id="hr-fecha" type="date" class="field" value="{datetime.now().strftime('%Y-%m-%d')}">
      </div>

      <div class="grid grid-cols-2 gap-3">
        <div><label class="lbl">Tipo de Ruta</label>
          <select id="hr-tipo-ruta" class="field">
            <option value="Ruta Local">Ruta Local (meta 3h)</option>
            <option value="Paquetería">Paquetería (meta 5h)</option>
          </select>
        </div>
        <div><label class="lbl">Destino</label>
          <input id="hr-destino" type="text" class="field" placeholder="Ej. CDMX, Toluca...">
        </div>
      </div>

      <div class="bg-gray-950/50 border border-gray-800 rounded-xl p-3 space-y-2">
        <p class="text-[9px] text-yellow-500 font-bold uppercase">Horarios del Día</p>
        <div class="grid grid-cols-1 gap-2">
          <div class="flex items-center justify-between gap-2">
            <div class="flex-1">
              <label class="lbl">Conocimiento de Ruta <span class="text-rose-400">máx 9:40</span></label>
              <input id="hr-0" type="time" class="field font-mono text-sm">
            </div>
          </div>
          <div class="flex items-center justify-between gap-2">
            <div class="flex-1">
              <label class="lbl">Entrega de Etiquetas <span class="text-rose-400">máx 9:55</span></label>
              <input id="hr-1" type="time" class="field font-mono text-sm">
            </div>
          </div>
          <div class="flex items-center justify-between gap-2">
            <div class="flex-1">
              <label class="lbl">Término de Preparación <span class="text-rose-400">máx 10:40</span></label>
              <input id="hr-2" type="time" class="field font-mono text-sm">
            </div>
          </div>
          <div class="flex items-center justify-between gap-2">
            <div class="flex-1">
              <label class="lbl">Entrega de Papeles <span class="text-rose-400">máx 11:00</span></label>
              <input id="hr-3" type="time" class="field font-mono text-sm">
            </div>
          </div>
          <div class="flex items-center justify-between gap-2">
            <div class="flex-1">
              <label class="lbl">Hora de Salida <span class="text-rose-400">máx 12:10</span></label>
              <input id="hr-4" type="time" class="field font-mono text-sm">
            </div>
          </div>
          <div>
            <label class="lbl">Hora de Regreso</label>
            <input id="hr-5" type="time" class="field font-mono text-sm">
          </div>
        </div>
      </div>

      <button onclick="guardarHoras()" class="w-full bg-blue-600 hover:bg-blue-500 text-white font-black py-2.5 rounded-xl text-xs uppercase font-custom transition-colors">Registrar Horas</button>
      <div id="res-hr" class="hidden p-2 text-center text-xs font-bold rounded-xl"></div>
    </div>

    <div class="lg:col-span-3 bg-gray-900/20 border border-gray-800/50 backdrop-blur-sm rounded-2xl p-6 shadow-2xl space-y-3">
      <h3 class="text-xs font-bold text-gray-400 border-b border-gray-800 pb-2 font-custom uppercase">Historial — Clic para ver detalle</h3>
      <div class="overflow-y-auto max-h-[560px] border border-gray-900 rounded-xl bg-gray-950/40">
        <table class="w-full text-left border-collapse">
          <thead><tr class="bg-gray-900/60 text-[10px] text-gray-400 border-b border-gray-800 uppercase font-bold tracking-wide sticky top-0 backdrop-blur">
            <th class="px-3 py-2">Fecha</th>
            <th class="px-3 py-2">Operador</th>
            <th class="px-3 py-2">Tipo</th>
            <th class="px-3 py-2">Destino</th>
            <th class="px-3 py-2 text-center">T. Prep</th>
            <th class="px-3 py-2 text-center">Efic.</th>
            <th class="px-3 py-2 text-center">Cumplimiento</th>
            <th class="px-3 py-2 text-center">Regreso</th>
          </tr></thead>
          <tbody>{filas_horas}</tbody>
        </table>
      </div>
    </div>
  </div>
</div>

<!-- ══ TAB COLABORADORES ══════════════════════════════════════════════ -->
<div id="tab-colaboradores" class="tab-content hidden space-y-4">
  <div class="flex justify-between items-center">
    <h3 class="text-xs font-bold text-gray-400 font-custom uppercase">Equipo Registrado ({len(colaboradores_activos)} colaboradores)</h3>
    <div class="flex items-center gap-2">
      {ver_inactivos_btn_html}
      {btn_agregar_colab_html}
    </div>
  </div>
  {box_inactivos_html}

  <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4" id="grid-colaboradores">
    {''.join([f"""
    <div onclick="abrirHistorial('{js_str(c['nombre'])}')" class="bg-gray-900/30 border border-gray-800 rounded-2xl p-4 space-y-3 shadow cursor-pointer hover:border-yellow-500/40 hover:bg-gray-900/50 transition-all duration-200 group">
      <div class="flex items-center gap-3">
        <div class="relative">
          <img src="/foto-colaborador/{c['nombre']}" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'" class="w-20 h-20 rounded-full object-cover border-2 border-yellow-500/40 shadow group-hover:border-yellow-500 transition-colors">
          <div class="w-20 h-20 rounded-full bg-yellow-500/10 border-2 border-yellow-500/30 items-center justify-center text-yellow-500 font-black text-2xl hidden" style="display:none">{c['nombre'][0].upper()}</div>
          <label onclick="event.stopPropagation()" class="absolute -bottom-1 -right-1 bg-gray-800 hover:bg-yellow-500 text-gray-400 hover:text-gray-900 border border-gray-700 rounded-full w-5 h-5 flex items-center justify-center cursor-pointer transition-colors text-[10px]" title="Cambiar foto">
            📷<input type="file" accept=".jpg,.jpeg,.png" onchange="subirFoto('{js_str(c['nombre'])}',this)" class="hidden">
          </label>
        </div>
        <div class="flex-1">
          <p class="text-sm font-black text-white group-hover:text-yellow-400 transition-colors">{c['nombre']}</p>
          <div class="flex items-center gap-1 flex-wrap mt-0.5">
            {iconos_puestos_html(c.get('puestos'), 15)}
            <p class="text-[10px] text-gray-500 uppercase">{", ".join(c.get('puestos') or [])}</p>
          </div>
          <p class="text-[10px] text-yellow-500/70">{len(c.get('actividades',[]))} actividades</p>
        </div>
        <div class="flex flex-col items-end gap-1">
          {acciones_colab_html(c)}
          <span class="text-[9px] text-gray-600 group-hover:text-yellow-500/60 transition-colors font-bold">Ver historial →</span>
        </div>
      </div>
      <div class="bg-gray-950/40 rounded-xl p-2 max-h-32 overflow-y-auto space-y-0.5">
        {''.join([f'<p class="text-[10px] text-gray-400 font-medium">• {act}</p>' for act in c.get('actividades',[])])}
      </div>
    </div>""" for c in colaboradores_activos])}
  </div>
</div>

{tab_checklists_html}

{tab_configuracion_html}

</div><!-- /main -->

<script>
const COLABS = {colabs_json};
const EVALS  = {evals_json};
const INCIDENCIAS_DATA = {json.dumps(incidencias)};
const HORAS_DATA       = {json.dumps(horas)};
const ACTIVIDADES_HORAS = {json.dumps(ACTIVIDADES_HORAS)};
const META_LOCAL = {META_LOCAL};
const META_PAQ   = {META_PAQ};
const PENALIZACION_POR_INCIDENCIA_PCT = {PENALIZACION_POR_INCIDENCIA_PCT};
const TIPOS_PUESTO_JS = {json.dumps(TIPOS_PUESTO)};
const PUESTO_ACTIVIDADES_JS = {json.dumps(PUESTO_ACTIVIDADES_SUGERIDAS)};
const PESOS_ACTIVIDADES_JS = {json.dumps(PESOS_ACTIVIDADES)};
const PUESTOS_EQUIPO_SUPERVISOR_JS = {json.dumps(PUESTOS_EQUIPO_SUPERVISOR)};
const PENALIZACION_EQUIPO_SUPERVISOR_PCT = {PENALIZACION_EQUIPO_SUPERVISOR_PCT};
const USUARIOS_DATA = {json.dumps(usuarios_list)};
const ES_ADMIN = {json.dumps(es_admin)};
const COLABS_DATA = COLABS;
const EVALS_DATA  = EVALS;
const MESES_ES_JS = ['Enero','Febrero','Marzo','Abril','Mayo','Junio','Julio','Agosto','Septiembre','Octubre','Noviembre','Diciembre'];
const ESCALA_JS = {json.dumps(ESCALA)};
const CHECKLISTS_SCHEMA_JS = {json.dumps(CHECKLISTS_SCHEMA, ensure_ascii=False)};

// Incidencias de un colaborador en un año/mes dado (para restar del promedio global).
function incidenciasDelMes(nombre, anio, mes) {{
  return INCIDENCIAS_DATA.filter(i => (i.colaboradores||[]).includes(nombre) && i.anio===anio && i.mes===mes).length;
}}

// Promedio ponderado de {{actividad: valor}} según PESOS_ACTIVIDADES_JS[puesto].
// Si el puesto no tiene tabla de pesos, o una actividad no está en la tabla,
// se le da un peso neutro (igual al promedio de los pesos definidos de ese
// puesto, o 1 si no hay tabla) para que el cálculo nunca se rompa.
function promedioPonderado(valores, puesto) {{
  const entradas = Object.entries(valores || {{}});
  if (entradas.length === 0) return 0;
  const pesosPuesto = PESOS_ACTIVIDADES_JS[puesto] || {{}};
  const pesosUpper = {{}};
  Object.entries(pesosPuesto).forEach(([k,v]) => {{ pesosUpper[k.toUpperCase()] = v; }});
  const listaPesos = Object.values(pesosPuesto);
  const pesoDefecto = listaPesos.length > 0 ? (listaPesos.reduce((a,b)=>a+b,0)/listaPesos.length) : 1;
  let total = 0, totalPeso = 0;
  entradas.forEach(([act, val]) => {{
    const p = pesosUpper[String(act).toUpperCase()] ?? pesoDefecto;
    total += val * p;
    totalPeso += p;
  }});
  return totalPeso > 0 ? (total/totalPeso) : 0;
}}

// Promedio del mes de un colaborador: ponderado por actividad (solo activas),
// menos la penalización por incidencias. extraCals (opcional) son días en
// memoria aún no guardados ({{dia: {{actividad: valor}}}}) que se suman a los
// ya guardados en EVALS_DATA (para la vista previa antes de guardar).
function promedioMensualColab(nombre, anio, mes, extraCals) {{
  const colab = COLABS_DATA.find(c => c.nombre === nombre);
  if (!colab) return null;
  const actsActivasSet = new Set((colab.actividades||[]).map(a=>a.toUpperCase()));
  const actMap = {{}};
  EVALS_DATA.filter(e => e.colaborador === nombre && e.anio === anio && e.mes === mes).forEach(e => {{
    if (e.calificaciones) Object.entries(e.calificaciones).forEach(([act,val]) => {{
      if (!actsActivasSet.has(act.toUpperCase())) return;
      if (!actMap[act]) actMap[act] = [];
      actMap[act].push(val);
    }});
  }});
  if (extraCals) {{
    Object.values(extraCals).forEach(cals => {{
      Object.entries(cals).forEach(([act,val]) => {{
        if (!actsActivasSet.has(act.toUpperCase())) return;
        if (!actMap[act]) actMap[act] = [];
        actMap[act].push(val);
      }});
    }});
  }}
  const actPromObj = {{}};
  Object.entries(actMap).forEach(([act, vals]) => {{
    actPromObj[act] = Math.round((vals.reduce((a,b)=>a+b,0)/vals.length/5)*100);
  }});
  const puestoPrincipal = (colab.puestos||[])[0] || '';
  const promBruto = Object.keys(actPromObj).length > 0 ? promedioPonderado(actPromObj, puestoPrincipal) : 0;
  const incCount = incidenciasDelMes(nombre, anio, mes);
  const penalInc = incCount * PENALIZACION_POR_INCIDENCIA_PCT;
  const promSinEquipo = Math.max(0, promBruto - penalInc);
  return {{ colab, actPromObj, puestos: colab.puestos||[], incCount, penalInc, promSinEquipo }};
}}

// Promedio del equipo a cargo del Supervisor de Piso (choferes A/B y
// auxiliares A/B) en un año/mes dado.
function promedioEquipoSupervisorMes(anio, mes) {{
  const valores = [];
  COLABS_DATA.forEach(c => {{
    if (!(c.puestos||[]).some(p => PUESTOS_EQUIPO_SUPERVISOR_JS.includes(p))) return;
    const d = promedioMensualColab(c.nombre, anio, mes);
    if (d) valores.push(d.promSinEquipo);
  }});
  return valores.length > 0 ? valores.reduce((a,b)=>a+b,0)/valores.length : null;
}}

// Ordena una lista de actividades de mayor a menor peso (jerarquía), según
// PESOS_ACTIVIDADES_JS[puesto]. Las que no tienen peso definido se van al
// final, en el orden en que ya estaban.
function ordenarPorPeso(actividades, puesto) {{
  const pesosPuesto = PESOS_ACTIVIDADES_JS[puesto] || {{}};
  const pesosUpper = {{}};
  Object.entries(pesosPuesto).forEach(([k,v]) => {{ pesosUpper[k.toUpperCase()] = v; }});
  return (actividades||[]).slice().sort((a,b) => {{
    const pa = pesosUpper[String(a).toUpperCase()];
    const pb = pesosUpper[String(b).toUpperCase()];
    if (pa === undefined && pb === undefined) return 0;
    if (pa === undefined) return 1;
    if (pb === undefined) return -1;
    return pb - pa;
  }});
}}

// ── Utilitario: escapar texto para insertarlo seguro en HTML ───────────────
function escAttr(str) {{
  return String(str).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/'/g,'&#39;');
}}

// ── Modo Enfoque: evaluación diaria rápida, operador por operador, pensada
// para hacerse parado en el almacén desde el celular o la tablet ──────────
let enfoque = {{ colabs: [], idx: 0, fecha: '', ratings: {{}} }};

function enfoqueParseFecha() {{
  const [y, m, d] = enfoque.fecha.split('-').map(Number);
  return {{ anio: y, mes: m, dia: d }};
}}

function enfoquePrecargar(nombre) {{
  const {{ anio, mes, dia }} = enfoqueParseFecha();
  const reg = EVALS_DATA.find(e => e.colaborador === nombre && e.anio === anio && e.mes === mes && e.dia === dia);
  enfoque.ratings[nombre] = reg ? Object.assign({{}}, reg.calificaciones || {{}}) : {{}};
}}

function abrirModoEnfoque() {{
  enfoque.colabs = COLABS_DATA.filter(c => c.activo !== false);
  if (!enfoque.colabs.length) {{ alert('No hay colaboradores activos para evaluar.'); return; }}
  const hoy = new Date();
  const pad = n => String(n).padStart(2, '0');
  enfoque.fecha = `${{hoy.getFullYear()}}-${{pad(hoy.getMonth()+1)}}-${{pad(hoy.getDate())}}`;
  document.getElementById('enfoque-fecha').value = enfoque.fecha;
  enfoque.idx = 0;
  enfoque.ratings = {{}};
  enfoque.colabs.forEach(c => enfoquePrecargar(c.nombre));
  document.getElementById('modal-enfoque').classList.remove('hidden');
  renderEnfoque();
}}

function cerrarModoEnfoque() {{
  document.getElementById('modal-enfoque').classList.add('hidden');
}}

function cambiarFechaEnfoque() {{
  enfoque.fecha = document.getElementById('enfoque-fecha').value;
  enfoque.colabs.forEach(c => enfoquePrecargar(c.nombre));
  renderEnfoque();
}}

function renderEnfoque() {{
  const colab = enfoque.colabs[enfoque.idx];
  const total = enfoque.colabs.length;
  document.getElementById('enfoque-progreso').innerText = `Colaborador ${{enfoque.idx+1}} de ${{total}} — ${{colab.nombre}}`;
  const puesto = (colab.puestos || [])[0] || '';
  const acts = ordenarPorPeso(colab.actividades || [], puesto);
  const ratingsColab = enfoque.ratings[colab.nombre] || {{}};

  let filas = '';
  if (!acts.length) {{
    filas = `<p class="text-[11px] text-gray-500 text-center py-6">Este colaborador no tiene actividades asignadas.</p>`;
  }} else {{
    acts.forEach((act, ai) => {{
      const actual = ratingsColab[act];
      let botones = '';
      for (let s = 0; s <= 5; s++) {{
        const activoCls = actual === s ? 'ring-2 ring-white scale-105' : 'opacity-50 hover:opacity-100';
        botones += `<button data-act-idx="${{ai}}" data-score="${{s}}" class="btn-enfoque-cal flex-1 py-3 rounded-lg text-sm font-black score-badge-${{s}} transition-all ${{activoCls}}">${{s}}</button>`;
      }}
      filas += `
        <div class="bg-gray-900/40 border border-gray-800 rounded-xl p-3 space-y-2">
          <p class="text-xs font-bold text-gray-200 uppercase">${{escAttr(act)}}</p>
          <div class="flex gap-1.5">${{botones}}</div>
          <p class="text-[9px] text-gray-500 text-center">${{actual !== undefined ? ESCALA_JS[actual] : 'Sin calificar'}}</p>
        </div>`;
    }});
  }}

  document.getElementById('enfoque-body').innerHTML = `
    <div class="flex items-center gap-3 mb-2">
      <img src="/foto-colaborador/${{encodeURIComponent(colab.nombre)}}" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'"
        class="w-14 h-14 rounded-xl object-cover border-2 border-blue-500/40 shadow">
      <div class="w-14 h-14 rounded-xl bg-blue-500/10 border-2 border-blue-500/30 items-center justify-center text-blue-400 font-black text-xl hidden">${{colab.nombre[0].toUpperCase()}}</div>
      <div>
        <p class="text-base font-black text-white uppercase font-custom">${{escAttr(colab.nombre)}}</p>
        <p class="text-[10px] text-gray-400 uppercase font-bold">${{escAttr((colab.puestos||[]).join(', '))}}</p>
      </div>
    </div>
    ${{filas}}
  `;

  enfoque._actsActuales = acts;
  document.querySelectorAll('.btn-enfoque-cal').forEach(btn => {{
    btn.addEventListener('click', () => {{
      const ai = parseInt(btn.dataset.actIdx);
      const score = parseInt(btn.dataset.score);
      enfoqueCalificar(enfoque._actsActuales[ai], score);
    }});
  }});

  const btnAtras = document.getElementById('enfoque-btn-atras');
  btnAtras.disabled = enfoque.idx === 0;
  btnAtras.classList.toggle('opacity-40', enfoque.idx === 0);
  document.getElementById('enfoque-btn-siguiente').innerText = (enfoque.idx === total - 1) ? 'Guardar y Finalizar ✓' : 'Guardar y Siguiente →';
}}

function enfoqueCalificar(actividad, score) {{
  const colab = enfoque.colabs[enfoque.idx];
  if (!enfoque.ratings[colab.nombre]) enfoque.ratings[colab.nombre] = {{}};
  enfoque.ratings[colab.nombre][actividad] = score;
  renderEnfoque();
}}

async function enfoqueGuardarActual() {{
  const colab = enfoque.colabs[enfoque.idx];
  const {{ anio, mes, dia }} = enfoqueParseFecha();
  const cals = enfoque.ratings[colab.nombre] || {{}};
  if (Object.keys(cals).length === 0) return true;
  try {{
    await fetch('/api/evaluacion', {{
      method: 'POST', headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify({{ colaborador: colab.nombre, anio, mes, dia, calificaciones: cals }})
    }});
    return true;
  }} catch (ex) {{
    alert('No se pudo guardar la evaluación de ' + colab.nombre + '. Revisa tu conexión.');
    return false;
  }}
}}

async function enfoqueGuardarYSiguiente() {{
  const btn = document.getElementById('enfoque-btn-siguiente');
  const textoOriginal = btn.innerText;
  btn.innerText = '⏳ Guardando...'; btn.disabled = true;
  const ok = await enfoqueGuardarActual();
  btn.disabled = false; btn.innerText = textoOriginal;
  if (!ok) return;
  if (enfoque.idx === enfoque.colabs.length - 1) {{
    alert('Evaluación del día guardada — ' + enfoque.colabs.length + ' colaborador(es).');
    cerrarModoEnfoque();
    location.reload();
    return;
  }}
  enfoque.idx++;
  renderEnfoque();
  document.getElementById('enfoque-body').scrollTop = 0;
}}

function enfoquePaso(delta) {{
  const nuevo = enfoque.idx + delta;
  if (nuevo < 0 || nuevo >= enfoque.colabs.length) return;
  enfoque.idx = nuevo;
  renderEnfoque();
}}

function fechaCortaArchivo() {{
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  return `${{d.getFullYear()}}${{pad(d.getMonth()+1)}}${{pad(d.getDate())}}_${{pad(d.getHours())}}${{pad(d.getMinutes())}}`;
}}

// ── Checklists digitales (F-CLA-xxx): formulario dinámico según CHECKLISTS_SCHEMA_JS ──
let checklistActual = null;
let chkFilaContador = 0;

function abrirChecklist(codigo) {{
  const schema = CHECKLISTS_SCHEMA_JS[codigo];
  if (!schema) return;
  checklistActual = codigo;
  document.getElementById('checklist-codigo-label').innerText = codigo;
  document.getElementById('checklist-titulo').innerText = schema.nombre;
  document.getElementById('res-checklist').classList.add('hidden');
  renderChecklistForm(codigo, schema);
  document.getElementById('modal-checklist').classList.remove('hidden');
}}

function campoHeaderHtml(campo) {{
  const tipo = campo.tipo === 'fecha' ? 'date' : 'text';
  const valorDefault = campo.tipo === 'fecha' ? new Date().toISOString().slice(0,10) : '';
  // font-size:16px es a propósito — con menos de 16px, Safari en iPad hace
  // zoom automático al tocar el campo, lo que puede sentirse como que "no
  // deja escribir" mientras la página se reacomoda.
  const mayus = campo.mayusculas
    ? ' style="font-size:16px;text-transform:uppercase;" oninput="this.value=this.value.toUpperCase()"'
    : ' style="font-size:16px;"';
  return `
    <div>
      <label class="lbl">${{escAttr(campo.label)}}</label>
      <input type="${{tipo}}" id="chk-h-${{campo.key}}" class="field"${{mayus}} autocomplete="off" value="${{escAttr(valorDefault)}}">
    </div>`;
}}

function renderChecklistForm(codigo, schema) {{
  let html = '<div class="grid grid-cols-1 sm:grid-cols-2 gap-3">' + schema.header.map(campoHeaderHtml).join('') + '</div>';

  if (schema.tipo === 'checklist2' || schema.tipo === 'checklist4') {{
    schema.secciones.forEach((sec, si) => {{
      html += `<div class="bg-gray-900/30 border border-gray-800 rounded-xl p-3 space-y-3">
        <p class="text-[11px] font-bold text-blue-400 uppercase">${{escAttr(sec.titulo)}}</p>`;
      sec.items.forEach((item, ii) => {{
        const clave = `${{si}}.${{ii}}`;
        const botones = schema.opciones.map(op => `
          <button type="button" data-clave="${{clave}}" data-valor="${{escAttr(op)}}" class="btn-chk-opt flex-1 py-2 px-1 rounded-lg text-[10px] font-bold border border-gray-700 text-gray-300 hover:border-yellow-500/50 transition-colors">${{escAttr(op)}}</button>
        `).join('');
        html += `
          <div class="space-y-1.5 pb-2 border-b border-gray-800/60 last:border-0 last:pb-0">
            <p class="text-[10px] text-gray-300">${{si+1}}.${{ii+1}} ${{escAttr(item)}}</p>
            <div class="flex gap-1.5" data-opts-clave="${{clave}}">${{botones}}</div>
            <input type="text" id="chk-obs-${{clave}}" placeholder="Observación (opcional)" class="field !py-1.5" style="font-size:16px;" autocomplete="off">
          </div>`;
      }});
      html += '</div>';
    }});
  }} else if (schema.tipo === 'tabla') {{
    html += `
      <div id="chk-tabla-filas" class="space-y-2"></div>
      <button type="button" id="btn-chk-add-fila" class="w-full border border-dashed border-gray-700 text-gray-400 hover:text-white hover:border-yellow-500/50 rounded-xl py-2 text-[10px] font-bold uppercase transition-colors">+ Agregar renglón</button>`;
  }} else if (schema.tipo === 'conteo') {{
    schema.grupos.forEach(grupo => {{
      html += `<div class="bg-gray-900/30 border border-gray-800 rounded-xl p-3 space-y-2">
        <p class="text-[11px] font-bold text-blue-400 uppercase">${{escAttr(grupo.titulo)}}</p>
        <div class="grid grid-cols-3 gap-2">`;
      grupo.campos.forEach(campo => {{
        html += `
          <div>
            <label class="lbl">${{escAttr(campo.label)}}</label>
            <input type="number" min="0" inputmode="numeric" id="chk-c-${{campo.key}}" class="field" value="0">
          </div>`;
      }});
      html += '</div></div>';
    }});
    if (schema.nota) {{
      html += `<p class="text-[9px] text-gray-500 italic">${{escAttr(schema.nota)}}</p>`;
    }}
    if (schema.notas) {{
      html += `
        <div>
          <label class="lbl">Notas</label>
          <textarea id="chk-notas" rows="3" class="field"></textarea>
        </div>`;
    }}
  }}

  if (schema.firma) {{
    html += `<div class="grid grid-cols-1 gap-3">${{bloqueFirmaHtml(0, schema.firma)}}</div>`;
  }} else if (schema.firmas) {{
    html += `<div class="grid grid-cols-1 sm:grid-cols-2 gap-3">` +
      schema.firmas.map((etiqueta, i) => bloqueFirmaHtml(i, etiqueta)).join('') +
      `</div>`;
  }}

  document.getElementById('checklist-form-body').innerHTML = html;

  if (schema.tipo === 'tabla') {{
    chkFilaContador = 0;
    document.getElementById('chk-tabla-filas').innerHTML = '';
    agregarFilaChecklist(schema);
    document.getElementById('btn-chk-add-fila').addEventListener('click', () => agregarFilaChecklist(schema));
  }}
  if (schema.tipo === 'checklist2' || schema.tipo === 'checklist4') {{
    document.querySelectorAll('.btn-chk-opt').forEach(btn => {{
      btn.addEventListener('click', () => seleccionarOpcionChecklist(btn));
    }});
  }}
  firmaPads = {{}};
  if (schema.firma) {{
    initFirmaCanvas(0);
  }} else if (schema.firmas) {{
    schema.firmas.forEach((_, i) => initFirmaCanvas(i));
  }}
  document.querySelectorAll('.btn-chk-firma-clear').forEach(btn => {{
    btn.addEventListener('click', () => limpiarFirma(parseInt(btn.dataset.idx)));
  }});
}}

function bloqueFirmaHtml(idx, etiqueta) {{
  return `
    <div class="bg-gray-900/30 border border-gray-800 rounded-xl p-3 space-y-2">
      <div class="flex items-center justify-between">
        <p class="text-[11px] font-bold text-blue-400 uppercase">${{escAttr(etiqueta)}}</p>
        <button type="button" class="btn-chk-firma-clear text-[9px] text-gray-500 hover:text-rose-400 font-bold uppercase underline" data-idx="${{idx}}">Borrar</button>
      </div>
      <canvas id="chk-firma-canvas-${{idx}}" class="w-full bg-white rounded-lg border border-gray-700" style="height:150px;touch-action:none;display:block;"></canvas>
      <p class="text-[9px] text-gray-500">Firma aquí con el dedo o el Apple Pencil.</p>
    </div>`;
}}

// ── Pad(s) de firma (canvas): funcionan con el dedo o con el Apple Pencil en
// el iPad gracias a los eventos de puntero (Pointer Events), que cubren
// mouse, touch y lápiz con una sola API. Se guarda un estado por índice
// porque algunos formatos (como el F-CLA-015) piden dos firmas ────────────
let firmaPads = {{}};  // idx -> {{ ctx, canvasEl, dibujando, ultimoPunto, tieneTrazo }}

function posicionEnCanvasFirma(canvas, evt) {{
  const rect = canvas.getBoundingClientRect();
  return {{ x: evt.clientX - rect.left, y: evt.clientY - rect.top }};
}}

function initFirmaCanvas(idx) {{
  const canvas = document.getElementById(`chk-firma-canvas-${{idx}}`);
  if (!canvas) return;
  const pad = {{ ctx: null, canvasEl: null, dibujando: false, ultimoPunto: null, tieneTrazo: false }};
  firmaPads[idx] = pad;

  requestAnimationFrame(() => {{
    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth || 300;
    const cssH = 150;
    canvas.width = Math.round(cssW * dpr);   // redimensionar limpia el canvas y resetea su transform
    canvas.height = Math.round(cssH * dpr);
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#FFFFFF';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.scale(dpr, dpr);
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.strokeStyle = '#111827';
    pad.ctx = ctx;
    pad.canvasEl = canvas;
  }});

  const empezarFirma = (e) => {{
    e.preventDefault();
    pad.dibujando = true;
    pad.ultimoPunto = posicionEnCanvasFirma(canvas, e);
  }};
  const dibujarFirma = (e) => {{
    if (!pad.dibujando || !pad.ctx) return;
    e.preventDefault();
    const p = posicionEnCanvasFirma(canvas, e);
    const presion = (e.pressure && e.pressure > 0) ? e.pressure : 0.5;
    pad.ctx.lineWidth = 1.4 + presion * 2.2;
    pad.ctx.beginPath();
    pad.ctx.moveTo(pad.ultimoPunto.x, pad.ultimoPunto.y);
    pad.ctx.lineTo(p.x, p.y);
    pad.ctx.stroke();
    pad.ultimoPunto = p;
    pad.tieneTrazo = true;
  }};
  const terminarFirma = () => {{ pad.dibujando = false; pad.ultimoPunto = null; }};

  canvas.addEventListener('pointerdown', empezarFirma);
  canvas.addEventListener('pointermove', dibujarFirma);
  canvas.addEventListener('pointerup', terminarFirma);
  canvas.addEventListener('pointerleave', terminarFirma);
  canvas.addEventListener('pointercancel', terminarFirma);
}}

function limpiarFirma(idx) {{
  const pad = firmaPads[idx];
  if (!pad || !pad.ctx || !pad.canvasEl) return;
  pad.ctx.save();
  pad.ctx.setTransform(1, 0, 0, 1, 0, 0);
  pad.ctx.fillStyle = '#FFFFFF';
  pad.ctx.fillRect(0, 0, pad.canvasEl.width, pad.canvasEl.height);
  pad.ctx.restore();
  pad.tieneTrazo = false;
}}

function obtenerFirmaDataURL(idx) {{
  const pad = firmaPads[idx];
  if (!pad || !pad.canvasEl || !pad.tieneTrazo) return null;
  return pad.canvasEl.toDataURL('image/png');
}}

function seleccionarOpcionChecklist(btn) {{
  const clave = btn.dataset.clave;
  document.querySelectorAll(`[data-opts-clave="${{clave}}"] .btn-chk-opt`).forEach(b => {{
    const activo = b === btn;
    b.classList.toggle('border-yellow-500', activo);
    b.classList.toggle('text-yellow-400', activo);
    b.classList.toggle('bg-yellow-500/10', activo);
    b.dataset.sel = activo ? '1' : '';
  }});
}}

function agregarFilaChecklist(schema) {{
  chkFilaContador++;
  const idx = chkFilaContador;
  const cont = document.getElementById('chk-tabla-filas');
  const div = document.createElement('div');
  div.className = 'grid gap-1.5 items-end bg-gray-900/30 border border-gray-800 rounded-xl p-2';
  div.style.gridTemplateColumns = `repeat(${{schema.columnas.length}}, 1fr) auto`;
  div.dataset.filaIdx = idx;
  let inner = '';
  schema.columnas.forEach(col => {{
    // font-size:16px evita el zoom automático de Safari en iPad al enfocar
    // el campo (sin !important, para que sí se aplique sobre "!py-1.5").
    if (col.tipo === 'select') {{
      const opts = (col.opciones||[]).map(o => `<option value="${{escAttr(o)}}">${{escAttr(o)}}</option>`).join('');
      inner += `<select class="field !py-1.5 chk-fila-campo" style="font-size:16px;" data-key="${{col.key}}"><option value="">—</option>${{opts}}</select>`;
    }} else {{
      const tipo = col.tipo === 'numero' ? 'number' : 'text';
      inner += `<input type="${{tipo}}" placeholder="${{escAttr(col.label)}}" class="field !py-1.5 chk-fila-campo" style="font-size:16px;" autocomplete="off" data-key="${{col.key}}">`;
    }}
  }});
  inner += `<button type="button" class="text-rose-500 hover:text-rose-400 font-bold px-2 btn-chk-del-fila">✕</button>`;
  div.innerHTML = inner;
  div.querySelector('.btn-chk-del-fila').addEventListener('click', () => div.remove());
  cont.appendChild(div);
}}

function recolectarChecklistDatos(codigo, schema) {{
  const header = {{}};
  schema.header.forEach(campo => {{
    header[campo.key] = document.getElementById(`chk-h-${{campo.key}}`).value;
  }});

  const payload = {{ header }};

  if (schema.tipo === 'checklist2' || schema.tipo === 'checklist4') {{
    const items = {{}};
    schema.secciones.forEach((sec, si) => {{
      sec.items.forEach((item, ii) => {{
        const clave = `${{si}}.${{ii}}`;
        const selBtn = document.querySelector(`[data-opts-clave="${{clave}}"] .btn-chk-opt[data-sel="1"]`);
        const obsInput = document.getElementById(`chk-obs-${{clave}}`);
        items[clave] = {{ valor: selBtn ? selBtn.dataset.valor : '', obs: obsInput ? obsInput.value : '' }};
      }});
    }});
    payload.items = items;
  }} else if (schema.tipo === 'tabla') {{
    const filas = [];
    document.querySelectorAll('#chk-tabla-filas > div').forEach(div => {{
      const fila = {{}};
      let tieneAlgo = false;
      div.querySelectorAll('.chk-fila-campo').forEach(inp => {{
        fila[inp.dataset.key] = inp.value;
        if (inp.value) tieneAlgo = true;
      }});
      if (tieneAlgo) filas.push(fila);
    }});
    payload.filas = filas;
  }} else if (schema.tipo === 'conteo') {{
    const conteo = {{}};
    schema.grupos.forEach(grupo => {{
      grupo.campos.forEach(campo => {{
        conteo[campo.key] = parseInt(document.getElementById(`chk-c-${{campo.key}}`).value) || 0;
      }});
    }});
    payload.conteo = conteo;
    if (schema.notas) {{
      const notasEl = document.getElementById('chk-notas');
      payload.notas = notasEl ? notasEl.value : '';
    }}
  }}

  if (schema.firma) {{
    payload.firma = obtenerFirmaDataURL(0);
  }} else if (schema.firmas) {{
    payload.firmas = schema.firmas.map((_, i) => obtenerFirmaDataURL(i));
  }}

  return payload;
}}

async function enviarChecklist() {{
  if (!checklistActual) return;
  const schema = CHECKLISTS_SCHEMA_JS[checklistActual];
  const payload = recolectarChecklistDatos(checklistActual, schema);
  const btn = document.getElementById('btn-generar-checklist');
  const textoOriginal = btn.innerText;
  btn.innerText = '⏳ Generando...'; btn.disabled = true;
  try {{
    const r = await fetch(`/api/checklist/${{checklistActual}}`, {{
      method: 'POST', headers: {{'Content-Type':'application/json'}},
      body: JSON.stringify(payload)
    }});
    if (!r.ok) {{ showRes('res-checklist', '⚠ Error al generar el documento.', 'err'); return; }}
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${{checklistActual}}_${{fechaCortaArchivo()}}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showRes('res-checklist', '✓ Documento generado — ábrelo y mándalo por correo a quien corresponda.', 'ok');
  }} catch (ex) {{
    showRes('res-checklist', '⚠ Error al generar el documento.', 'err');
  }} finally {{
    btn.innerText = textoOriginal; btn.disabled = false;
  }}
}}

// ── Descargar Excel evaluaciones ──────────────────────────────────────────
async function descargarExcelEval() {{
  const sel = document.getElementById('kpi-mes-selector').value;
  if (!sel || sel === 'Sin datos') {{ alert('Selecciona un mes primero.'); return; }}
  const [anio, mes] = sel.split('-');
  const btn = document.querySelector('[onclick="descargarExcelEval()"]');
  const textoOriginal = btn.innerText;
  btn.innerText = '⏳ Generando...'; btn.disabled = true;
  try {{
    const r = await fetch(`/api/exportar-evaluaciones?anio=${{anio}}&mes=${{mes}}`);
    if (!r.ok) {{ alert('Error al generar el Excel.'); return; }}
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Evaluaciones_LUQROSS_${{MESES_ES_JS[parseInt(mes)-1]}}_${{anio}}.xlsx`;
    a.click();
    URL.revokeObjectURL(url);
  }} finally {{
    btn.innerText = textoOriginal; btn.disabled = false;
  }}
}}

// ── Promedio Global por mes ───────────────────────────────────────────────
function actualizarPromedioGlobal() {{
  const sel = document.getElementById('kpi-mes-selector').value;
  if (!sel || sel === 'Sin datos') return;
  const [anio, mes] = sel.split('-').map(Number);
  const evsMes = EVALS_DATA.filter(e => e.anio === anio && e.mes === mes);
  const prom = evsMes.length > 0
    ? Math.round(evsMes.reduce((a,b) => a + b.pct, 0) / evsMes.length * 10) / 10
    : 0;
  const el = document.getElementById('kpi-prom-valor');
  el.innerText = prom + '%';
  el.className = 'text-2xl font-black font-custom ' + (prom>=80?'text-emerald-400':prom>=60?'text-yellow-400':'text-rose-400');
  document.getElementById('kpi-mes-label').innerText = MESES_ES_JS[mes-1] + ' ' + anio;

  // Incidencias abiertas, solo del mes seleccionado (no todas las históricas)
  const incMes = INCIDENCIAS_DATA.filter(i => i.estatus === 'Abierta' && i.anio === anio && i.mes === mes).length;
  const elInc = document.getElementById('kpi-inc-abiertas');
  if (elInc) elInc.innerText = incMes;
}}

// ── Meta Preparación: desglose por mes seleccionado ────────────────────────
function actualizarMetaPrep() {{
  const sel = document.getElementById('prep-mes-selector').value;
  if (!sel || sel === 'Sin datos') return;
  const [anio, mes] = sel.split('-').map(Number);
  const horasMes = HORAS_DATA.filter(h => h.anio === anio && h.mes === mes && h.minutos_prep !== null && h.minutos_prep !== undefined);

  const totalH  = horasMes.length;
  const enMeta  = horasMes.filter(h => h.efic_prep !== null && h.efic_prep !== undefined && h.efic_prep >= 100).length;
  const pctCump = totalH > 0 ? Math.round((enMeta/totalH)*1000)/10 : null;

  const localH = horasMes.filter(h => (h.colaborador||'').toUpperCase() !== 'ALMACEN');
  const paqH   = horasMes.filter(h => (h.colaborador||'').toUpperCase() === 'ALMACEN');
  const localOk = localH.filter(h => h.efic_prep !== null && h.efic_prep !== undefined && h.efic_prep >= 100).length;
  const paqOk   = paqH.filter(h => h.efic_prep !== null && h.efic_prep !== undefined && h.efic_prep >= 100).length;
  const pctLocal = localH.length ? Math.round((localOk/localH.length)*1000)/10 : null;
  const pctPaq   = paqH.length   ? Math.round((paqOk/paqH.length)*1000)/10     : null;

  const avgMins = arr => arr.length ? arr.reduce((a,b)=>a+b.minutos_prep,0)/arr.length : null;
  const minsAHms = m => {{
    if (m === null || m === undefined) return '—';
    const h = Math.floor(m/60), mi = Math.round(m%60);
    return String(h).padStart(2,'0') + ':' + String(mi).padStart(2,'0') + ':00';
  }};
  const colorFor = p => p===null ? 'text-gray-400' : p>=80  ? 'text-emerald-400' : p>=60 ? 'text-yellow-400' : 'text-rose-400';
  const bgFor    = p => p===null ? 'bg-gray-800'   : p>=100 ? 'bg-emerald-500'   : p>=80 ? 'bg-yellow-500'  : 'bg-rose-500';
  const pctTxt   = p => p!==null ? p+'%' : '—';

  const valorEl = document.getElementById('prep-pct-valor');
  valorEl.innerText = pctTxt(pctCump);
  valorEl.className = 'text-2xl font-black font-custom ' + colorFor(pctCump);
  document.getElementById('prep-pct-local').innerText = pctTxt(pctLocal);
  document.getElementById('prep-pct-paq').innerText   = pctTxt(pctPaq);

  document.getElementById('prep-modal-label').innerText = `Registros de ${{MESES_ES_JS[mes-1]}} ${{anio}}`;
  document.getElementById('prep-avg-local').innerText   = minsAHms(avgMins(localH));
  document.getElementById('prep-avg-paq').innerText     = minsAHms(avgMins(paqH));
  document.getElementById('prep-rutas-local').innerText = `${{localOk}}/${{localH.length}}`;
  document.getElementById('prep-rutas-paq').innerText   = `${{paqOk}}/${{paqH.length}}`;

  const badgeLocal = document.getElementById('prep-badge-local');
  badgeLocal.innerText = pctTxt(pctLocal);
  badgeLocal.className = 'font-black text-sm px-3 py-1 rounded-lg text-white ' + bgFor(pctLocal);
  const badgePaq = document.getElementById('prep-badge-paq');
  badgePaq.innerText = pctTxt(pctPaq);
  badgePaq.className = 'font-black text-sm px-3 py-1 rounded-lg text-white ' + bgFor(pctPaq);
}}

// ── Tarjetas equipo ───────────────────────────────────────────────────────
function abrirTarjetasColaboradores() {{
  document.getElementById('modal-equipo').classList.remove('hidden');
  renderTarjetasEquipo();
}}

function renderTarjetasEquipo() {{
  const sel = document.getElementById('equipo-mes-selector').value;
  if (!sel || sel === 'Sin datos') return;
  const [anio, mes] = sel.split('-').map(Number);
  const container = document.getElementById('equipo-tarjetas-container');
  container.innerHTML = '<p class="text-center text-gray-500 text-xs py-4 col-span-3">Calculando...</p>';

  setTimeout(() => {{
    container.innerHTML = '';

    // Primera pasada: promedio ponderado + incidencias de cada colaborador.
    // Se necesita de antemano porque el Supervisor de Piso también depende
    // del promedio de su equipo (choferes y auxiliares).
    const datos = [];
    COLABS_DATA.forEach(colab => {{
      const evsMes = EVALS_DATA.filter(e => e.colaborador === colab.nombre && e.anio === anio && e.mes === mes);
      if (evsMes.length === 0) return;
      const actsActivasSet = new Set((colab.actividades||[]).map(a=>a.toUpperCase()));
      const actMap = {{}};
      evsMes.forEach(e => {{
        if (e.calificaciones) Object.entries(e.calificaciones).forEach(([act, val]) => {{
          if (!actsActivasSet.has(act.toUpperCase())) return;
          if (!actMap[act]) actMap[act] = [];
          actMap[act].push(val);
        }});
      }});
      const actProms = Object.entries(actMap).map(([act, vals]) => ({{
        act, pct: Math.round((vals.reduce((a,b)=>a+b,0)/vals.length/5)*100)
      }})).sort((a,b) => b.pct - a.pct);
      const actPromObj = {{}};
      actProms.forEach(a => {{ actPromObj[a.act] = a.pct; }});
      const puestoPrincipal = (colab.puestos||[])[0] || '';
      const promBruto = actProms.length > 0 ? promedioPonderado(actPromObj, puestoPrincipal) : 0;
      const incCountEquipo = incidenciasDelMes(colab.nombre, anio, mes);
      const penalInc = incCountEquipo * PENALIZACION_POR_INCIDENCIA_PCT;
      const promSinEquipo = Math.max(0, promBruto - penalInc);
      datos.push({{ colab, actProms, incCountEquipo, penalInc, promSinEquipo, puestos: colab.puestos||[] }});
    }});

    // Promedio del equipo a cargo del Supervisor de Piso.
    const valoresEquipo = datos.filter(d => d.puestos.some(p => PUESTOS_EQUIPO_SUPERVISOR_JS.includes(p)))
                                .map(d => d.promSinEquipo);
    const promedioEquipoSupervisor = valoresEquipo.length > 0
      ? valoresEquipo.reduce((a,b)=>a+b,0)/valoresEquipo.length : null;

    // Segunda pasada: renderizar tarjetas.
    datos.forEach(d => {{
      const {{ colab, actProms, incCountEquipo, penalInc }} = d;
      let promTotal = d.promSinEquipo;
      let penalEquipo = 0;
      const esSupervisor = d.puestos.includes('Supervisor de Piso');
      if (esSupervisor && promedioEquipoSupervisor !== null) {{
        const huecoEquipo = Math.max(0, 100 - promedioEquipoSupervisor);
        penalEquipo = huecoEquipo * PENALIZACION_EQUIPO_SUPERVISOR_PCT;
        promTotal = Math.max(0, promTotal - penalEquipo);
      }}
      promTotal = Math.round(promTotal);
      const colorTotal = promTotal>=80?'text-emerald-400':promTotal>=60?'text-yellow-400':'text-rose-400';
      const notas = [];
      if (incCountEquipo > 0) notas.push(`−${{penalInc}}% por ${{incCountEquipo}} incidencia${{incCountEquipo===1?'':'s'}}`);
      if (penalEquipo > 0) notas.push(`−${{Math.round(penalEquipo*10)/10}}% por equipo a cargo (${{Math.round(promedioEquipoSupervisor*10)/10}}%)`);
      const filasActs = actProms.map(a => {{
        const c = a.pct>=80?'text-emerald-400':a.pct>=60?'text-yellow-400':'text-rose-400';
        return `<tr class="border-b border-gray-800/50">
          <td class="py-1.5 pr-3 text-[10px] text-gray-300 uppercase">${{a.act}}</td>
          <td class="py-1.5 text-right font-black text-[11px] ${{c}}">${{a.pct}}%</td>
        </tr>`;
      }}).join('');
      container.innerHTML += `
      <div class="bg-gray-900/60 border border-gray-700 rounded-2xl p-4 space-y-3">
        <div class="flex items-center gap-3">
          <img src="/foto-colaborador/${{colab.nombre}}"
            onerror="this.style.display='none';this.nextElementSibling.style.display='flex'"
            class="w-16 h-16 rounded-full object-cover border-2 border-yellow-500/40 shrink-0">
          <div class="w-16 h-16 rounded-full bg-yellow-500/10 border-2 border-yellow-500/30 items-center justify-center text-yellow-500 font-black text-2xl shrink-0" style="display:none">${{colab.nombre[0]}}</div>
          <div class="flex-1 min-w-0">
            <p class="font-black text-white text-sm uppercase leading-tight">${{colab.nombre}}</p>
            <p class="text-[10px] text-gray-400 font-bold uppercase">${{(colab.puestos||[]).join(', ')}}</p>
            <p class="text-[10px] text-yellow-500">${{MESES_ES_JS[mes-1]}} ${{anio}}</p>
          </div>
          <div class="text-right shrink-0">
            <p class="text-[9px] text-gray-500 uppercase font-bold">TOTAL</p>
            <p class="text-2xl font-black ${{colorTotal}} font-custom">${{promTotal}}%</p>
            ${{notas.map(n => `<p class="text-[8px] text-rose-400 font-bold mt-0.5">${{n}}</p>`).join('')}}
          </div>
        </div>
        <table class="w-full border-collapse">
          <thead><tr class="border-b border-gray-700">
            <th class="text-left text-[9px] text-gray-500 uppercase font-bold py-1">Actividad</th>
            <th class="text-right text-[9px] text-gray-500 uppercase font-bold py-1">Puntaje</th>
          </tr></thead>
          <tbody>${{filasActs}}</tbody>
        </table>
        <div class="flex gap-2 text-[9px] flex-wrap pt-1 border-t border-gray-800">
          <span class="bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 px-2 py-0.5 rounded-full font-bold">≥80% Excelente</span>
          <span class="bg-blue-500/10 text-blue-400 border border-blue-500/20 px-2 py-0.5 rounded-full font-bold">60-79% En observación</span>
          <span class="bg-rose-500/10 text-rose-400 border border-rose-500/20 px-2 py-0.5 rounded-full font-bold">&lt;60% Crítico</span>
        </div>
      </div>`;
    }});
    if (!container.innerHTML) {{
      container.innerHTML = '<p class="text-center text-gray-500 text-xs py-8 col-span-3">No hay evaluaciones para este mes.</p>';
    }}
  }}, 50);
}}

// ── Importar Excel masivo ─────────────────────────────────────────────────
async function importarExcel() {{
  const fileInput = document.getElementById('excel-import-file');
  const resDiv    = document.getElementById('res-import');
  if (!fileInput.files || !fileInput.files[0]) {{
    resDiv.innerHTML = '<p class="text-xs text-rose-400 font-bold">⚠ Selecciona un archivo Excel primero.</p>';
    resDiv.classList.remove('hidden');
    return;
  }}
  resDiv.innerHTML = '<p class="text-xs text-yellow-500 font-bold animate-pulse">⏳ Procesando archivo, espera...</p>';
  resDiv.classList.remove('hidden');

  const fd = new FormData();
  fd.append('file', fileInput.files[0]);

  try {{
    const r = await fetch('/api/importar-excel', {{ method: 'POST', body: fd }});
    const d = await r.json();

    if (d.status === 'success') {{
      let html = `<div class="bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-4 space-y-3">
        <p class="text-xs font-black text-emerald-400">✓ ${{d.message}}</p>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">`;
      d.resumen.forEach(r => {{
        html += `<div class="flex items-center justify-between bg-gray-950/60 rounded-lg px-3 py-2 text-[11px]">
          <span class="font-bold text-white uppercase">${{r.colaborador}}</span>
          <span class="text-emerald-400 font-black">${{r.dias}} días</span>
        </div>`;
      }});
      html += '</div>';
      if (d.errores && d.errores.length > 0) {{
        html += `<div class="border-t border-gray-800 pt-2 space-y-1">
          <p class="text-[10px] font-bold text-orange-400 uppercase">Advertencias:</p>
          ${{d.errores.map(e => `<p class="text-[10px] text-orange-400">⚠ ${{e}}</p>`).join('')}}
        </div>`;
      }}
      html += `<button onclick="location.reload()" class="w-full bg-emerald-600 hover:bg-emerald-500 text-white font-black py-2 rounded-xl text-xs uppercase font-custom transition-colors">Recargar para ver datos</button>`;
      html += '</div>';
      resDiv.innerHTML = html;
    }} else {{
      resDiv.innerHTML = `<p class="text-xs text-rose-400 font-bold bg-rose-500/10 border border-rose-500/20 rounded-xl p-3">⚠ Error: ${{d.message}}</p>`;
    }}
  }} catch(err) {{
    resDiv.innerHTML = '<p class="text-xs text-rose-400 font-bold bg-rose-500/10 border border-rose-500/20 rounded-xl p-3">⚠ Error de conexión.</p>';
  }}
}}

// ── Historial de calificaciones por colaborador ───────────────────────────
let mhChart = null;
function abrirHistorial(nombre) {{
  const colab = COLABS.find(c => c.nombre === nombre);
  if (!colab) return;

  const foto = document.getElementById('mh-foto');
  const init = document.getElementById('mh-init');
  foto.src = `/foto-colaborador/${{nombre}}`;
  foto.style.display = 'block'; init.style.display = 'none';
  init.innerText = nombre[0].toUpperCase();
  document.getElementById('mh-nombre').innerText = nombre;
  document.getElementById('mh-puesto').innerText = (colab.puestos||[]).join(', ');

  const evs = EVALS.filter(e => e.colaborador === nombre);
  const porMes = {{}};
  evs.forEach(e => {{
    const key = `${{e.anio}}-${{String(e.mes).padStart(2,'0')}}`;
    if (!porMes[key]) porMes[key] = {{ anio:e.anio, mes:e.mes, dias:[], pcts:[], cals:{{}} }};
    porMes[key].dias.push(e.dia);
    porMes[key].pcts.push(e.pct);
    Object.entries(e.calificaciones).forEach(([act,val]) => {{
      if (!porMes[key].cals[act]) porMes[key].cals[act] = [];
      porMes[key].cals[act].push(val);
    }});
  }});

  const MES = ['','Enero','Febrero','Marzo','Abril','Mayo','Junio','Julio','Agosto','Septiembre','Octubre','Noviembre','Diciembre'];
  const keys = Object.keys(porMes).sort();
  const totalDias = evs.length;
  const promGlobal = totalDias > 0 ? (evs.reduce((a,b)=>a+b.pct,0)/totalDias).toFixed(1) : 0;
  const cg = parseFloat(promGlobal)>=80?'text-emerald-400':parseFloat(promGlobal)>=60?'text-yellow-400':'text-rose-400';

  document.getElementById('mh-resumen').innerHTML = `
    <div class="bg-gray-950/60 border border-gray-800 rounded-xl p-3 text-center">
      <p class="text-[9px] text-gray-500 uppercase font-bold mb-1">Meses Evaluados</p>
      <p class="text-2xl font-black text-yellow-500 font-custom">${{keys.length}}</p>
    </div>
    <div class="bg-gray-950/60 border border-gray-800 rounded-xl p-3 text-center">
      <p class="text-[9px] text-gray-500 uppercase font-bold mb-1">Días Totales</p>
      <p class="text-2xl font-black text-blue-400 font-custom">${{totalDias}}</p>
    </div>
    <div class="bg-gray-950/60 border border-gray-800 rounded-xl p-3 text-center">
      <p class="text-[9px] text-gray-500 uppercase font-bold mb-1">Promedio Global</p>
      <p class="text-2xl font-black ${{cg}} font-custom">${{promGlobal}}%</p>
    </div>`;

  let filas = '';
  if (!keys.length) {{
    filas = '<tr><td colspan="5" class="p-6 text-center text-xs text-gray-500">No hay evaluaciones registradas aún.</td></tr>';
  }} else {{
    keys.forEach(key => {{
      const d = porMes[key];
      const prom = (d.pcts.reduce((a,b)=>a+b,0)/d.pcts.length).toFixed(1);
      const col  = parseFloat(prom)>=80?'text-emerald-400':parseFloat(prom)>=60?'text-yellow-400':'text-rose-400';
      const bg   = parseFloat(prom)>=80?'bg-emerald-500':parseFloat(prom)>=60?'bg-yellow-500':'bg-rose-500';
      let mejorAct='—',mejorPct=0,peorAct='—',peorPct=101;
      Object.entries(d.cals).forEach(([act,vals]) => {{
        const p=Math.round((vals.reduce((a,b)=>a+b,0)/vals.length/5)*100);
        if(p>mejorPct){{mejorPct=p;mejorAct=act;}}
        if(p<peorPct){{peorPct=p;peorAct=act;}}
      }});
      filas+=`<tr class="border-b border-gray-800/60 hover:bg-gray-900/30 transition-colors text-xs">
        <td class="px-4 py-3 font-bold text-white">${{MES[d.mes]}} ${{d.anio}}</td>
        <td class="px-4 py-3 text-center text-gray-400 font-bold">${{d.dias.length}}</td>
        <td class="px-4 py-3">
          <div class="flex items-center gap-2">
            <div class="w-20 h-2 bg-gray-800 rounded-full overflow-hidden"><div class="${{bg}} h-full rounded-full" style="width:${{Math.min(parseFloat(prom),100)}}%"></div></div>
            <span class="font-black ${{col}}">${{prom}}%</span>
          </div>
        </td>
        <td class="px-4 py-3 text-emerald-400 text-[10px] font-medium max-w-[130px] truncate" title="${{mejorAct}} (${{mejorPct}}%)">${{mejorAct}}</td>
        <td class="px-4 py-3 text-rose-400 text-[10px] font-medium max-w-[130px] truncate" title="${{peorAct}} (${{peorPct}}%)">${{peorAct}}</td>
      </tr>`;
    }});
  }}
  document.getElementById('mh-tabla').innerHTML = filas;

  const labels = keys.map(k=>{{ const d=porMes[k]; return MES[d.mes].substring(0,3)+' '+d.anio; }});
  const data   = keys.map(k=>{{ const d=porMes[k]; return (d.pcts.reduce((a,b)=>a+b,0)/d.pcts.length).toFixed(1); }});
  const ptColors = data.map(v=>parseFloat(v)>=80?'#10b981':parseFloat(v)>=60?'#f59e0b':'#f43f5e');
  if(mhChart) mhChart.destroy();
  mhChart = new Chart(document.getElementById('mh-chart'),{{
    type:'line',
    data:{{ labels, datasets:[{{ data, borderColor:'#eab308', backgroundColor:'rgba(234,179,8,0.08)',
      borderWidth:2, pointRadius:5, pointBackgroundColor:ptColors, pointBorderColor:'#fff',
      pointBorderWidth:1.5, fill:true, tension:0.3 }}] }},
    options:{{ responsive:true, maintainAspectRatio:false,
      plugins:{{ legend:{{display:false}}, tooltip:{{callbacks:{{label:ctx=>` ${{ctx.parsed.y}}%`}}}} }},
      scales:{{
        x:{{ ticks:{{color:'#6b7280',font:{{size:9}}}}, grid:{{color:'#1f2937'}} }},
        y:{{ min:0, max:100, ticks:{{color:'#6b7280',font:{{size:9}},callback:v=>v+'%'}}, grid:{{color:'#1f2937'}} }}
      }}
    }}
  }});
  document.getElementById('modal-historial').classList.remove('hidden');
}}

// ── Calendario interactivo KPI ────────────────────────────────────────────
const MESES_ES = ['Enero','Febrero','Marzo','Abril','Mayo','Junio','Julio','Agosto','Septiembre','Octubre','Noviembre','Diciembre'];
let kpiAnio = new Date().getFullYear();
let kpiMes  = new Date().getMonth() + 1; // 1-12

function iniciarCalendarioKpi() {{
  document.getElementById('kpi-anio-display').innerText = kpiAnio;
  const grid = document.getElementById('kpi-meses-grid');
  grid.innerHTML = '';
  MESES_ES.forEach((m, i) => {{
    const mesN = i + 1;
    const activo = mesN === kpiMes;
    const btn = document.createElement('button');
    btn.innerText = m.substring(0,3);
    btn.className = `text-[10px] font-bold py-1.5 px-1 rounded-lg transition-all ${{
      activo
        ? 'bg-yellow-500 text-gray-950 shadow-lg shadow-yellow-500/20'
        : 'text-gray-400 hover:bg-gray-800 hover:text-white'
    }}`;
    btn.onclick = () => {{ kpiMes = mesN; iniciarCalendarioKpi(); renderKpiCharts(); }};
    grid.appendChild(btn);
  }});
  document.getElementById('kpi-filtro-label').innerText = `${{MESES_ES[kpiMes-1]}} ${{kpiAnio}}`;
}}

function cambiarAnioKpi(dir) {{
  kpiAnio += dir;
  iniciarCalendarioKpi();
  renderKpiCharts();
}}

function limpiarFiltroKpi() {{
  kpiAnio = new Date().getFullYear();
  kpiMes  = new Date().getMonth() + 1;
  document.getElementById('kpi-colab-sel').value = '';
  iniciarCalendarioKpi();
  renderKpiCharts();
}}

// ── Descargar la pestaña de KPIs como imagen ───────────────────────────────
async function descargarImagenKpi() {{
  const btn = document.getElementById('btn-descargar-kpi-img');
  const textoOriginal = btn.innerText;
  btn.innerText = '⏳ Generando...'; btn.disabled = true;
  try {{
    const nodo = document.getElementById('tab-kpi');
    const canvas = await html2canvas(nodo, {{
      backgroundColor: '#0f172a',
      scale: 2,
      useCORS: true,
      ignoreElements: (el) => el.id === 'btn-descargar-kpi-img'
    }});
    const sel = document.getElementById('kpi-filtro-label') ? document.getElementById('kpi-filtro-label').innerText.trim() : '';
    const sufijo = sel ? '_' + sel.replace(/\\s+/g,'_') : '';
    const a = document.createElement('a');
    a.href = canvas.toDataURL('image/png');
    a.download = `KPIs_LUQROSS${{sufijo}}.png`;
    a.click();
  }} catch (err) {{
    alert('No se pudo generar la imagen. Intenta de nuevo.');
    console.error(err);
  }} finally {{
    btn.innerText = textoOriginal; btn.disabled = false;
  }}
}}

// ── Foto colaborador en evaluación ────────────────────────────────────────
function actualizarFotoEval() {{
  const nombre = document.getElementById('eval-colab-sel').value;
  const box    = document.getElementById('eval-foto-box');
  if (!nombre) {{ box.classList.add('hidden'); return; }}
  const colab = COLABS.find(c => c.nombre === nombre);
  box.classList.remove('hidden');
  box.style.display = 'block';
  const img  = document.getElementById('eval-foto-img');
  const init = document.getElementById('eval-foto-init');
  const badge = document.getElementById('eval-foto-badge');
  img.src = `/foto-colaborador/${{nombre}}`;
  img.style.display = 'block';
  init.style.display = 'none';
  init.innerText = nombre[0].toUpperCase();
  badge.innerText = colab ? (colab.puestos||[]).join(', ') : '';
}}
function switchTab(name) {{
  document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
  document.getElementById('tab-' + name).classList.remove('hidden');
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('btn-' + name).classList.add('active');
  if (name === 'kpi') {{ iniciarCalendarioKpi(); renderKpiCharts(); }}
}}
window.addEventListener('DOMContentLoaded', () => {{
  switchTab('evaluacion');
  iniciarCalendarioKpi();
  renderSeleccionColabs();
  actualizarPromedioGlobal();
  actualizarMetaPrep();
}});

// ── Calendario evaluación ─────────────────────────────────────────────────
let evalData = {{}};  // dia -> {{ actividad -> score }}
let diasSeleccionados = new Set();  // días marcados con el checkbox del encabezado

function actualizarContadorDiasSel() {{
  const el = document.getElementById('dias-sel-count');
  if (el) el.innerText = diasSeleccionados.size;
}}

function toggleDiaSel(dia, checked) {{
  if (checked) diasSeleccionados.add(dia); else diasSeleccionados.delete(dia);
  actualizarContadorDiasSel();
}}

function seleccionarTodosDias() {{
  document.querySelectorAll('.dia-chk').forEach(chk => {{ chk.checked = true; diasSeleccionados.add(Number(chk.dataset.dia)); }});
  actualizarContadorDiasSel();
}}

function deseleccionarTodosDias() {{
  document.querySelectorAll('.dia-chk').forEach(chk => {{ chk.checked = false; }});
  diasSeleccionados.clear();
  actualizarContadorDiasSel();
}}

function renderSeleccionColabs() {{
  const activos = COLABS_DATA.filter(c => c.activo !== false);
  const cont = document.getElementById('cal-container');
  if (!activos.length) {{
    cont.innerHTML = '<p class="text-xs text-gray-500 text-center py-8">No hay colaboradores activos todavía.</p>';
    return;
  }}
  cont.innerHTML = `
    <p class="text-[10px] text-gray-500 mb-3">Elige a quién vas a evaluar:</p>
    <div class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 gap-3">
      ${{activos.map(c => `
        <div onclick="seleccionarColabEval('${{js_str_js(c.nombre)}}')" class="bg-gray-900/30 border border-gray-800 rounded-xl p-3 flex flex-col items-center gap-2 cursor-pointer hover:border-yellow-500/40 hover:bg-gray-900/50 transition-all">
          <div class="relative w-14 h-14">
            <img src="/foto-colaborador/${{c.nombre}}" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'" class="w-14 h-14 rounded-full object-cover border-2 border-yellow-500/40">
            <div class="w-14 h-14 rounded-full bg-yellow-500/10 border-2 border-yellow-500/30 items-center justify-center text-yellow-500 font-black text-lg hidden absolute inset-0" style="display:none">${{c.nombre[0].toUpperCase()}}</div>
          </div>
          <p class="text-[10px] font-bold text-white text-center uppercase leading-tight">${{c.nombre}}</p>
        </div>
      `).join('')}}
    </div>`;
}}

function js_str_js(s) {{
  return String(s).replace(/\\\\/g,"\\\\\\\\").replace(/'/g,"\\\\'");
}}

function seleccionarColabEval(nombre) {{
  document.getElementById('eval-colab-sel').value = nombre;
  cargarCalendario();
  actualizarFotoEval();
}}

function cargarCalendario() {{
  const nombre = document.getElementById('eval-colab-sel').value;
  const mes    = document.getElementById('eval-mes').value;
  diasSeleccionados = new Set();
  actualizarContadorDiasSel();
  if (!nombre || !mes) {{
    renderSeleccionColabs();
    document.getElementById('btn-guardar-eval').classList.add('hidden');
    return;
  }}

  const [anio, mesN] = mes.split('-').map(Number);
  const colab   = COLABS.find(c => c.nombre === nombre);
  if (!colab) return;

  // Cargar evals existentes del mes (esto sí reemplaza evalData con lo ya guardado)
  evalData = {{}};
  EVALS.filter(e => e.colaborador===nombre && e.anio===anio && e.mes===mesN).forEach(e => {{
    evalData[e.dia] = e.calificaciones;
  }});

  renderTablaCalendario(anio, mesN, colab);
}}

function marcarSeleccionadosExcelente() {{
  const nombre = document.getElementById('eval-colab-sel').value;
  const mes    = document.getElementById('eval-mes').value;
  if (!nombre || !mes) {{ showRes('res-eval','⚠ Selecciona colaborador y mes.','err'); return; }}
  if (diasSeleccionados.size === 0) {{ showRes('res-eval','⚠ Marca al menos un día con la casilla en el encabezado de la tabla.','err'); return; }}
  const [anio, mesN] = mes.split('-').map(Number);
  const colab = COLABS.find(c => c.nombre === nombre);
  if (!colab) return;
  const acts = colab.actividades || [];
  if (!acts.length) return;
  const dias = Array.from(diasSeleccionados).sort((a,b)=>a-b);
  if (!confirm(`¿Marcar las ${{acts.length}} actividades de ${{dias.length}} día(s) (${{dias.join(', ')}}) como Excelente (5)? Luego puedes bajar las que necesiten ajuste, antes de guardar.`)) return;
  dias.forEach(dia => {{
    if (!evalData[dia]) evalData[dia] = {{}};
    acts.forEach(act => {{ evalData[dia][act] = 5; }});
  }});
  renderTablaCalendario(anio, mesN, colab);
}}

function renderTablaCalendario(anio, mesN, colab) {{
  const diasMes = new Date(anio, mesN, 0).getDate();
  // Solo las actividades activas del colaborador — las desactivadas no se
  // muestran aquí (su historial se conserva en la base de datos y en el
  // Excel exportado puede consultarse aparte si algún día hace falta).
  // Se ordenan de mayor a menor peso (jerarquía) para mostrar primero las
  // actividades más importantes. (ordenarPorPeso ya devuelve una copia, no
  // muta colab.actividades, que se reutiliza en otras funciones como
  // marcarSeleccionadosExcelente)
  const actividades = ordenarPorPeso(colab.actividades || [], (colab.puestos||[])[0] || '');

  // Días de la semana — sin domingos (dow=0)
  const DIAS_SEM = ['D','L','M','M','J','V','S'];
  // Lista de días hábiles (lun-sab)
  const diasHabiles = [];
  for (let d = 1; d <= diasMes; d++) {{
    const dow = new Date(anio, mesN-1, d).getDay();
    if (dow !== 0) diasHabiles.push({{ d, dow }});
  }}

  let headerDias = '<th class="cal-cell bg-gray-900 text-yellow-500 font-bold sticky left-0 z-10 min-w-[180px] text-left px-2">ACTIVIDAD</th>';
  diasHabiles.forEach(({{ d, dow }}) => {{
    const hoy = new Date();
    const esHoy = (d===hoy.getDate()&&mesN===hoy.getMonth()+1&&anio===hoy.getFullYear());
    const esSab = dow === 6;
    headerDias += `<th class="cal-cell ${{esHoy?'bg-yellow-500/20 text-yellow-400':esSab?'bg-blue-900/20 text-blue-400':'bg-gray-900 text-gray-400'}} font-bold">
      <input type="checkbox" class="dia-chk accent-emerald-500 mb-0.5" data-dia="${{d}}" onchange="toggleDiaSel(${{d}}, this.checked)" ${{diasSeleccionados.has(d)?'checked':''}}>
      <div>${{d}}</div><div class="text-[8px]">${{DIAS_SEM[dow]}}</div>
    </th>`;
  }});

  let filas = '';
  actividades.forEach(act => {{
    let fila = `<td class="cal-cell bg-gray-950/60 text-gray-300 font-bold sticky left-0 z-10 text-left px-2 text-[10px] uppercase whitespace-nowrap">${{act}}</td>`;
    diasHabiles.forEach(({{ d }}) => {{
      const score = evalData[d]?.[act] ?? '';
      const cls   = score !== '' ? `score-badge-${{score}}` : 'bg-gray-900/40 text-gray-700';
      fila += `<td class="cal-cell cursor-pointer hover:ring-1 hover:ring-yellow-500 transition-all" onclick="ciclarScore(this,${{d}},'${{act.replace(/'/g,"\\\\'")}}')">
        <div class="rounded text-[10px] font-black py-0.5 px-1 ${{cls}}">${{score !== '' ? score : '·'}}</div>
      </td>`;
    }});
    filas += `<tr class="hover:bg-gray-900/20 transition-colors">${{fila}}</tr>`;
  }});

  // Fila promedio (ponderado según el puesto del colaborador)
  const puestoPrincipalCal = (colab.puestos||[])[0] || '';
  let filaProm = `<td class="cal-cell bg-gray-900 text-yellow-500 font-black sticky left-0 z-10 text-left px-2 text-[10px] uppercase">PROMEDIO %</td>`;
  diasHabiles.forEach(({{ d }}) => {{
    const dayVals = evalData[d] || {{}};
    if (Object.keys(dayVals).length > 0) {{
      const avg = promedioPonderado(dayVals, puestoPrincipalCal);
      const pct = Math.round((avg/5)*100);
      const col = pct>=80?'text-emerald-400':pct>=60?'text-yellow-400':'text-rose-400';
      filaProm += `<td class="cal-cell bg-gray-900/60 font-black ${{col}} text-[10px]">${{pct}}%</td>`;
    }} else {{
      filaProm += `<td class="cal-cell bg-gray-900/60 text-gray-700 text-[10px]">—</td>`;
    }}
  }});
  filas += `<tr class="border-t border-gray-700">${{filaProm}}</tr>`;

  document.getElementById('cal-container').innerHTML = `
    <table class="border-collapse text-center" style="table-layout:fixed;">
      <thead><tr>${{headerDias}}</tr></thead>
      <tbody>${{filas}}</tbody>
    </table>`;

  document.getElementById('btn-guardar-eval').classList.remove('hidden');
  actualizarContadorDiasSel();
}}

function ciclarScore(td, dia, actividad) {{
  if (!evalData[dia]) evalData[dia] = {{}};
  const actual = evalData[dia][actividad];
  // Empieza en 5 (Excelente) y de ahí va bajando con cada clic: 5,4,3,2,1,0,5,...
  const nuevo  = (actual === undefined || actual === null) ? 5 : (actual + 5) % 6;
  evalData[dia][actividad] = nuevo;
  const div = td.querySelector('div');
  div.className = `rounded text-[10px] font-black py-0.5 px-1 score-badge-${{nuevo}}`;
  div.innerText = nuevo;
  // Actualizar fila promedio
  const nombre = document.getElementById('eval-colab-sel').value;
  const mes    = document.getElementById('eval-mes').value;
  const [anio, mesN] = mes.split('-').map(Number);
  cargarCalendarioSilencioso(anio, mesN, nombre);
}}

function cargarCalendarioSilencioso(anio, mesN, nombre) {{
  // Recalcular solo promedios sin rerenderizar toda la tabla
  const diasMes = new Date(anio, mesN, 0).getDate();
  const colab = COLABS.find(c=>c.nombre===nombre);
  if(!colab) return;
  const puestoPrincipalCal = (colab.puestos||[])[0] || '';
  // Buscar la última fila (promedio)
  const table = document.querySelector('#cal-container table tbody');
  if(!table) return;
  const lastRow = table.lastElementChild;
  if(!lastRow) return;
  const cells = lastRow.querySelectorAll('td');
  for(let d=1;d<=diasMes;d++) {{
    const dayVals = evalData[d] || {{}};
    const cell = cells[d];
    if(!cell) continue;
    if(Object.keys(dayVals).length>0) {{
      const avg=promedioPonderado(dayVals, puestoPrincipalCal);
      const pct=Math.round((avg/5)*100);
      cell.className=`cal-cell bg-gray-900/60 font-black text-[10px] ${{pct>=80?'text-emerald-400':pct>=60?'text-yellow-400':'text-rose-400'}}`;
      cell.innerText=pct+'%';
    }}
  }}
}}

async function guardarEvaluacion() {{
  const nombre = document.getElementById('eval-colab-sel').value;
  const mes    = document.getElementById('eval-mes').value;
  if (!nombre || !mes) {{ showRes('res-eval','⚠ Selecciona colaborador y mes.','err'); return; }}
  const [anio,mesN] = mes.split('-').map(Number);
  const promesas = [];
  for (const [diaStr, cals] of Object.entries(evalData)) {{
    if (Object.keys(cals).length === 0) continue;
    promesas.push(fetch('/api/evaluacion',{{
      method:'POST',headers:{{'Content-Type':'application/json'}},
      body:JSON.stringify({{colaborador:nombre,anio,mes:mesN,dia:parseInt(diaStr),calificaciones:cals}})
    }}));
  }}
  await Promise.all(promesas);
  showRes('res-eval',`✓ Evaluación guardada — ${{Object.keys(evalData).length}} días registrados.`,'ok');
  setTimeout(()=>location.reload(),1000);
}}

// ── Tarjeta visual ────────────────────────────────────────────────────────
function verTarjeta() {{
  const nombre = document.getElementById('eval-colab-sel').value;
  const mes    = document.getElementById('eval-mes').value;
  if (!nombre) {{ alert('Selecciona un colaborador.'); return; }}
  const [anio,mesN] = mes.split('-').map(Number);
  const colab = COLABS.find(c=>c.nombre===nombre);
  if (!colab) return;

  // Promedio ponderado por actividad (solo activas) + incidencias, sumando
  // también los días en memoria aún no guardados (evalData).
  const d = promedioMensualColab(nombre, anio, mesN, evalData);

  const meses=['Enero','Febrero','Marzo','Abril','Mayo','Junio','Julio','Agosto','Septiembre','Octubre','Noviembre','Diciembre'];
  const mesNombre=meses[mesN-1];

  let filasTarjeta='';
  // Solo las actividades activas del colaborador, ordenadas de mayor a
  // menor peso (jerarquía).
  const actsActivas=ordenarPorPeso(colab.actividades||[], (colab.puestos||[])[0] || '');
  actsActivas.forEach(act=>{{
    const pct = d && d.actPromObj[act] !== undefined ? d.actPromObj[act] : null;
    const color=pct===null?'text-gray-500':pct>=80?'text-emerald-400':pct>=60?'text-yellow-400':'text-rose-400';
    filasTarjeta+=`<tr class="border-b border-gray-800/60">
      <td class="py-1.5 px-2 text-[10px] font-bold text-gray-300 uppercase">${{act}}</td>
      <td class="py-1.5 px-2 text-right font-black text-sm ${{color}}">${{pct!==null?pct+'%':'—'}}</td>
    </tr>`;
  }});

  const incCountTarjeta = d ? d.incCount : 0;
  const penalTarjeta = d ? d.penalInc : 0;
  let promTotal = d ? d.promSinEquipo : 0;
  let penalEquipoTarjeta = 0;
  let promedioEquipoTarjeta = null;
  const esSupervisorTarjeta = (colab.puestos||[]).includes('Supervisor de Piso');
  if (esSupervisorTarjeta) {{
    promedioEquipoTarjeta = promedioEquipoSupervisorMes(anio, mesN);
    if (promedioEquipoTarjeta !== null) {{
      const huecoEquipoTarjeta = Math.max(0, 100 - promedioEquipoTarjeta);
      penalEquipoTarjeta = huecoEquipoTarjeta * PENALIZACION_EQUIPO_SUPERVISOR_PCT;
      promTotal = Math.max(0, promTotal - penalEquipoTarjeta);
    }}
  }}
  promTotal = Math.round(promTotal);
  const colorTotal=promTotal>=80?'text-emerald-400':promTotal>=60?'text-yellow-400':'text-rose-400';
  const notasTarjeta = [];
  if (incCountTarjeta > 0) notasTarjeta.push(`−${{penalTarjeta}}% por ${{incCountTarjeta}} incidencia${{incCountTarjeta===1?'':'s'}}`);
  if (penalEquipoTarjeta > 0) notasTarjeta.push(`−${{Math.round(penalEquipoTarjeta*10)/10}}% por equipo a cargo (${{Math.round(promedioEquipoTarjeta*10)/10}}%)`);

  document.getElementById('modal-tarjeta-body').innerHTML=`
    <div class="space-y-4">
      <div class="flex items-center gap-4">
        <img src="/foto-colaborador/${{nombre}}" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'"
          class="w-20 h-20 rounded-xl object-cover border-2 border-yellow-500/40 shadow-lg">
        <div class="w-20 h-20 rounded-xl bg-yellow-500/10 border-2 border-yellow-500/30 items-center justify-center text-yellow-500 font-black text-3xl hidden">${{nombre[0].toUpperCase()}}</div>
        <div>
          <p class="text-lg font-black text-white uppercase font-custom">${{nombre}}</p>
          <p class="text-xs text-gray-400 uppercase font-bold">${{(colab.puestos||[]).join(', ')}}</p>
          <p class="text-xs text-yellow-500/70 mt-1">${{mesNombre}} ${{anio}}</p>
        </div>
        <div class="ml-auto text-right">
          <p class="text-[9px] text-gray-500 uppercase font-bold">Total</p>
          <p class="text-3xl font-black ${{colorTotal}} font-custom">${{promTotal}}%</p>
          ${{notasTarjeta.map(n => `<p class="text-[9px] text-rose-400 font-bold mt-0.5">${{n}}</p>`).join('')}}
        </div>
      </div>
      <div class="bg-gray-950/60 border border-gray-800 rounded-xl overflow-hidden">
        <table class="w-full">
          <thead><tr class="bg-gray-900 text-[9px] text-gray-400 uppercase font-bold border-b border-gray-800">
            <th class="px-2 py-2 text-left">Actividad</th><th class="px-2 py-2 text-right">Puntaje</th>
          </tr></thead>
          <tbody>${{filasTarjeta}}</tbody>
        </table>
      </div>
      <div class="flex gap-2 flex-wrap text-[9px]">
        <span class="score-badge-5 px-2 py-0.5 rounded font-bold">≥80% Excelente</span>
        <span class="score-badge-3 px-2 py-0.5 rounded font-bold">60-79% En observación</span>
        <span class="score-badge-0 px-2 py-0.5 rounded font-bold">&lt;60% Crítico</span>
      </div>
    </div>`;
  document.getElementById('modal-tarjeta').classList.remove('hidden');
}}

function toggleTipoPersonalizado() {{
  const tipo = document.getElementById('inc-tipo').value;
  const box  = document.getElementById('inc-tipo-custom-box');
  box.classList.toggle('hidden', tipo !== 'Otro');
  if (tipo !== 'Otro') document.getElementById('inc-tipo-custom').value = '';
}}

function toggleTipoPuestoPersonalizado() {{
  const otroChecked = document.querySelector('.col-puesto-chk[value="Otro"]')?.checked;
  const box = document.getElementById('col-puesto-custom-box');
  box.classList.toggle('hidden', !otroChecked);
  if (!otroChecked) document.getElementById('col-puesto-custom').value = '';
}}

// Agrega al textarea de actividades las actividades oficiales (del descriptivo
// de puesto) de los tipos de puesto marcados, sin borrar ni duplicar nada de
// lo que ya esté escrito — solo complementa.
// ── Actividades del colaborador: filas con casilla activa/inactiva ────────
// En vez de un textarea donde una línea se puede borrar sin querer, cada
// actividad es su propia fila: la casilla la oculta de la evaluación diaria
// sin eliminarla (se puede reactivar cuando quieras); el botón 🗑 sí la
// quita de la lista, pero solo antes de dar clic en "Guardar".
let colabActsState = []; // [{{nombre, activa}}]

function renderColabActsRows() {{
  const cont = document.getElementById('col-actividades-list');
  if (!colabActsState.length) {{
    cont.innerHTML = '<p class="text-[10px] text-gray-600 py-2 text-center">Sin actividades todavía. Agrega una abajo o carga las del descriptivo de puesto.</p>';
    return;
  }}
  cont.innerHTML = colabActsState.map((a,i) => `
    <div class="flex items-center gap-2 bg-gray-950/60 rounded-lg px-2 py-1.5">
      <input type="checkbox" class="accent-emerald-500" ${{a.activa?'checked':''}} onchange="toggleColabActFila(${{i}})" title="${{a.activa?'Desmarcar para dejar de evaluarla (no se borra)':'Marcar para volver a evaluarla'}}">
      <span class="flex-1 text-[11px] ${{a.activa?'text-gray-200':'text-gray-600 line-through'}}">${{a.nombre}}</span>
      <button type="button" onclick="eliminarColabActFila(${{i}})" title="Eliminar definitivamente (no solo ocultar)" class="text-gray-600 hover:text-rose-400 text-xs px-1">🗑</button>
    </div>`).join('');
}}

function toggleColabActFila(i) {{
  if (!colabActsState[i]) return;
  colabActsState[i].activa = !colabActsState[i].activa;
  renderColabActsRows();
}}

function eliminarColabActFila(i) {{
  if (!colabActsState[i]) return;
  if (!confirm(`¿Eliminar definitivamente "${{colabActsState[i].nombre}}"? Si solo quieres dejar de evaluarla, mejor desmarca su casilla.`)) return;
  colabActsState.splice(i,1);
  renderColabActsRows();
}}

function agregarColabActManual() {{
  const input = document.getElementById('col-actividad-nueva');
  const nombre = input.value.trim();
  if (!nombre) return;
  if (colabActsState.some(a=>a.nombre.toUpperCase()===nombre.toUpperCase())) {{
    showRes('res-colab','⚠ Esa actividad ya está en la lista.','err');
    document.getElementById('res-colab').classList.remove('hidden');
    return;
  }}
  colabActsState.push({{nombre, activa:true}});
  input.value='';
  renderColabActsRows();
}}

function cargarActividadesSugeridas() {{
  const puestos = Array.from(document.querySelectorAll('.col-puesto-chk:checked')).map(el=>el.value);
  if (!puestos.length) {{ showRes('res-colab','⚠ Marca primero al menos un tipo de puesto.','err'); document.getElementById('res-colab').classList.remove('hidden'); return; }}
  const actualesNorm = colabActsState.map(a=>a.nombre.toUpperCase());
  let agregadas = 0;
  puestos.forEach(p => {{
    (PUESTO_ACTIVIDADES_JS[p]||[]).forEach(act => {{
      if (!actualesNorm.includes(act.toUpperCase())) {{
        colabActsState.push({{nombre:act, activa:true}});
        actualesNorm.push(act.toUpperCase());
        agregadas++;
      }}
    }});
  }});
  renderColabActsRows();
  if (agregadas) showRes('res-colab',`✓ Se agregaron ${{agregadas}} actividad(es) del descriptivo de puesto. Puedes desmarcarlas o editarlas antes de guardar.`,'ok');
  else showRes('res-colab','Ya tenías todas las actividades oficiales de ese puesto — no se agregó nada nuevo.','ok');
  document.getElementById('res-colab').classList.remove('hidden');
}}

// Borra TODAS las actividades actuales de la lista (en memoria, nada se
// guarda hasta darle "Guardar Cambios") y las deja solo con las oficiales
// del descriptivo de puesto de los tipos de puesto marcados — un "borrón y
// cuenta nueva" para cuando la lista ya no refleja el puesto real.
function reemplazarActividadesSugeridas() {{
  const puestos = Array.from(document.querySelectorAll('.col-puesto-chk:checked')).map(el=>el.value);
  if (!puestos.length) {{ showRes('res-colab','⚠ Marca primero al menos un tipo de puesto.','err'); document.getElementById('res-colab').classList.remove('hidden'); return; }}
  if (!confirm('Esto va a BORRAR todas las actividades actuales de la lista (de la pantalla, aún no se guarda nada) y dejar solo las oficiales del descriptivo de puesto marcado. ¿Continuar?')) return;
  const nuevas = [];
  const vistas = new Set();
  puestos.forEach(p => {{
    (PUESTO_ACTIVIDADES_JS[p]||[]).forEach(act => {{
      if (!vistas.has(act.toUpperCase())) {{
        nuevas.push({{nombre:act, activa:true}});
        vistas.add(act.toUpperCase());
      }}
    }});
  }});
  colabActsState = nuevas;
  renderColabActsRows();
  showRes('res-colab',`✓ Se reemplazó la lista por las ${{nuevas.length}} actividad(es) oficiales del descriptivo de puesto. Dale "Guardar Cambios" para confirmar.`,'ok');
  document.getElementById('res-colab').classList.remove('hidden');
}}

function previsualizarFotoInc(input) {{
  if (!input.files || !input.files[0]) return;
  const url = URL.createObjectURL(input.files[0]);
  document.getElementById('inc-foto-img').src = url;
  document.getElementById('inc-foto-preview').classList.remove('hidden');
}}

function limpiarFotoInc() {{
  document.getElementById('inc-foto-input').value = '';
  document.getElementById('inc-foto-preview').classList.add('hidden');
  document.getElementById('inc-foto-img').src = '';
}}

function verFotoInc(src) {{
  document.getElementById('modal-foto-inc-img').src = src;
  document.getElementById('modal-foto-inc').classList.remove('hidden');
}}

// ── Modal resolver incidencia ─────────────────────────────────────────────
function abrirModalResolver(id) {{
  document.getElementById('resolver-inc-id').value = id;
  document.getElementById('resolver-solucion').value = '';
  document.getElementById('resolver-por').value = '';
  document.getElementById('res-resolver').classList.add('hidden');
  document.getElementById('modal-resolver').classList.remove('hidden');
}}

async function confirmarResolucion() {{
  const id       = parseInt(document.getElementById('resolver-inc-id').value);
  const solucion = document.getElementById('resolver-solucion').value.trim();
  const por      = document.getElementById('resolver-por').value;
  if (!solucion) {{ showRes('res-resolver','⚠ Escribe la solución aplicada.','err'); return; }}
  if (!por)      {{ showRes('res-resolver','⚠ Selecciona quién resuelve.','err'); return; }}
  const r = await fetch(`/api/incidencia/${{id}}/resolver`, {{
    method:'PATCH', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{ solucion, resuelto_por: por }})
  }});
  if (r.ok) {{
    document.getElementById('modal-resolver').classList.add('hidden');
    location.reload();
  }} else showRes('res-resolver','⚠ Error al resolver.','err');
}}

// ── Guardar incidencia ────────────────────────────────────────────────────
async function guardarInc() {{
  const ingresadoPor = document.getElementById('inc-ingresado-por').value;
  const colabs = Array.from(document.querySelectorAll('.inc-colab-chk:checked')).map(el=>el.value);
  const resp  = document.getElementById('inc-resp').value.trim();
  const tipo  = document.getElementById('inc-tipo').value;
  const tipoCustom = document.getElementById('inc-tipo-custom')?.value.trim() || '';
  if (!ingresadoPor) {{ showRes('res-inc','⚠ Selecciona quién ingresa la incidencia.','err'); return; }}
  if (!colabs.length || !resp) {{ showRes('res-inc','⚠ Selecciona al menos un colaborador y completa el responsable.','err'); return; }}
  if (tipo === 'Otro' && !tipoCustom) {{ showRes('res-inc','⚠ Especifica el tipo de incidencia.','err'); return; }}

  const payload = {{
    colaboradores: colabs, tipo, tipo_personalizado: tipoCustom,
    responsable: resp, ingresado_por: ingresadoPor,
    observaciones: document.getElementById('inc-obs').value,
    fecha: document.getElementById('inc-fecha').value
  }};
  const r = await fetch('/api/incidencia',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(payload)}});
  if (!r.ok) {{ showRes('res-inc','⚠ Error al guardar.','err'); return; }}
  const d = await r.json();

  // Subir foto si hay una seleccionada
  const fotoInput = document.getElementById('inc-foto-input');
  if (fotoInput.files && fotoInput.files[0]) {{
    if (d.id) {{
      const fd = new FormData();
      fd.append('file', fotoInput.files[0]);
      await fetch(`/api/incidencia/${{d.id}}/foto`, {{method:'POST', body:fd}});
    }}
  }}

  showRes('res-inc','✓ Incidencia registrada.','ok');
  setTimeout(()=>location.reload(),800);
}}

async function resolverInc(id) {{
  // Redirige al modal — función de compatibilidad
  abrirModalResolver(id);
}}

// ── Actualizar hora de regreso ────────────────────────────────────────────
function abrirModalRegreso(colaborador, fecha) {{
  document.getElementById('regreso-colaborador').value = colaborador;
  document.getElementById('regreso-fecha').value = fecha;
  document.getElementById('regreso-nombre-display').innerText = colaborador;
  document.getElementById('regreso-fecha-display').innerText = fecha;
  document.getElementById('regreso-hora').value = '';
  document.getElementById('res-regreso').classList.add('hidden');
  document.getElementById('modal-regreso').classList.remove('hidden');
}}

async function guardarRegreso() {{
  const colaborador  = document.getElementById('regreso-colaborador').value;
  const fecha        = document.getElementById('regreso-fecha').value;
  const hora_regreso = document.getElementById('regreso-hora').value;
  if (!hora_regreso) {{ showRes('res-regreso','⚠ Ingresa la hora de regreso.','err'); return; }}
  const r = await fetch('/api/horas/regreso', {{
    method: 'PATCH',
    headers: {{'Content-Type':'application/json'}},
    body: JSON.stringify({{ colaborador, fecha, hora_regreso }})
  }});
  if (r.ok) {{
    showRes('res-regreso','✓ Hora de regreso guardada.','ok');
    setTimeout(() => location.reload(), 800);
  }} else {{
    showRes('res-regreso','⚠ Error al guardar.','err');
  }}
}}

// ── Guardar horas ────────────────────────────────────────────────────────
async function guardarHoras() {{
  const colab = document.getElementById('hr-colab').value;
  const fecha = document.getElementById('hr-fecha').value;
  const tipo  = document.getElementById('hr-tipo-ruta').value;
  const dest  = document.getElementById('hr-destino').value;
  if (!colab || !fecha) {{ showRes('res-hr','⚠ Selecciona operador y fecha.','err'); return; }}

  const horas = {{}};
  ACTIVIDADES_HORAS.forEach((act,i) => {{
    const v = document.getElementById('hr-'+i).value;
    if (v) horas[act] = v;
  }});

  const r = await fetch('/api/horas', {{
    method: 'POST', headers: {{'Content-Type':'application/json'}},
    body: JSON.stringify({{ colaborador:colab, fecha, tipo_ruta:tipo, destino:dest, horas }})
  }});
  const d = await r.json();
  if (r.ok) {{
    let msg = '✓ Horas guardadas.';
    if (d.minutos_prep) msg += ` Preparación: ${{d.minutos_prep}} min`;
    if (d.efic_prep)    msg += ` · Eficiencia: ${{d.efic_prep}}% (${{d.nivel_prep}})`;
    showRes('res-hr', msg, 'ok');
    setTimeout(() => location.reload(), 1000);
  }} else showRes('res-hr','⚠ Error al guardar.','err');
}}

function verHoras(h) {{
  const col_niv = {{'Óptimo':'text-emerald-400','Aceptable':'text-yellow-400','Por mejorar':'text-rose-400'}};
  const cn = col_niv[h.nivel_prep] || 'text-gray-400';
  let rows = '';
  ACTIVIDADES_HORAS.forEach(act => {{
    const v   = h.horas[act] || '—';
    const cum = h.cumplimientos?.[act];
    const ok  = cum ? (cum.cumple ? '✓' : '✗') : '';
    const cc  = cum ? (cum.cumple ? 'text-emerald-400' : 'text-rose-400') : 'text-gray-600';
    const meta = cum ? ` <span class="text-gray-600">(máx ${{cum.meta}})</span>` : '';
    rows += `<div class="flex justify-between items-center py-1.5 border-b border-gray-800/60 text-xs">
      <span class="text-gray-400">${{act}}</span>
      <span class="font-mono font-bold text-yellow-500">${{v}}${{meta}} <span class="${{cc}} font-black">${{ok}}</span></span>
    </div>`;
  }});
  const eficHTML = h.efic_prep
    ? `<div class="flex justify-between items-center py-2 text-xs border-t border-gray-700 mt-1">
        <span class="font-bold text-gray-300">Eficiencia Preparación</span>
        <span class="font-black text-lg ${{cn}}">${{h.efic_prep}}% <span class="text-xs">${{h.nivel_prep}}</span></span>
       </div>
       <div class="flex justify-between items-center py-1 text-xs">
        <span class="text-gray-500">Meta (${{h.tipo_ruta}})</span>
        <span class="font-bold text-gray-400">${{h.meta_prep}} min</span>
       </div>
       <div class="flex justify-between items-center py-1 text-xs">
        <span class="text-gray-500">Tiempo real prep.</span>
        <span class="font-bold text-white">${{h.minutos_prep}} min</span>
       </div>`
    : '';
  const rutaHTML = h.minutos_ruta
    ? `<div class="flex justify-between items-center py-1 text-xs">
        <span class="text-gray-500">Duración de ruta</span>
        <span class="font-bold text-blue-400">${{h.minutos_ruta}} min</span>
       </div>` : '';

  document.getElementById('modal-horas-body').innerHTML = `
    <div class="space-y-1">
      <div class="flex justify-between text-[10px] text-gray-500 mb-2">
        <span class="font-bold text-white uppercase">${{h.colaborador}}</span>
        <span>${{h.fecha}} · ${{h.tipo_ruta}}</span>
      </div>
      ${{h.destino ? `<p class="text-[10px] text-blue-400 mb-2">Destino: ${{h.destino}}</p>` : ''}}
      ${{rows}}
      ${{eficHTML}}
      ${{rutaHTML}}
    </div>`;
  document.getElementById('modal-horas').classList.remove('hidden');
}}

// ── Guardar tiempo ────────────────────────────────────────────────────────
function actualizarMeta(){{
  const t=document.getElementById('tp-tipo').value;
  document.getElementById('meta-disp').innerText=t==='Ruta Local'?'3h 00min':'5h 00min';
}}
async function guardarTiempo(){{
  const colab=document.getElementById('tp-colab').value;
  const min=parseInt(document.getElementById('tp-min').value);
  if(!colab||!min||min<1){{showRes('res-tp','⚠ Completa todos los campos.','err');return;}}
  const r=await fetch('/api/tiempo',{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{colaborador:colab,tipo_ruta:document.getElementById('tp-tipo').value,
      modelo_tarea:document.getElementById('tp-mod').value||'General',
      minutos:min,observaciones:document.getElementById('tp-obs').value}})}});
  const d=await r.json();
  if(r.ok){{showRes('res-tp',`✓ Eficiencia: ${{d.eficiencia}}% (${{d.nivel}})`,'ok');setTimeout(()=>location.reload(),900);}}
  else showRes('res-tp','⚠ Error.','err');
}}

// ── Colaboradores ────────────────────────────────────────────────────────
function abrirAgregarColab(){{
  document.getElementById('col-editando').value='';
  document.getElementById('modal-colab-titulo').innerText='Agregar Colaborador';
  document.getElementById('btn-guardar-colab').innerText='Agregar Colaborador';
  const nombreInput=document.getElementById('col-nombre');
  nombreInput.value='';
  nombreInput.removeAttribute('readonly');
  nombreInput.classList.remove('opacity-60');
  document.querySelectorAll('.col-puesto-chk').forEach(chk=>chk.checked=false);
  document.getElementById('col-puesto-custom').value='';
  document.getElementById('col-puesto-custom-box').classList.add('hidden');
  colabActsState=[];
  renderColabActsRows();
  document.getElementById('res-colab').classList.add('hidden');
  document.getElementById('modal-colab').classList.remove('hidden');
}}

function abrirEditarColab(nombre){{
  const colab=COLABS_DATA.find(c=>c.nombre===nombre);
  if(!colab)return;
  document.getElementById('col-editando').value=nombre;
  document.getElementById('modal-colab-titulo').innerText='Editar Colaborador';
  document.getElementById('btn-guardar-colab').innerText='Guardar Cambios';
  const nombreInput=document.getElementById('col-nombre');
  nombreInput.value=nombre;
  nombreInput.setAttribute('readonly','readonly');
  nombreInput.classList.add('opacity-60');
  const puestosActuales=colab.puestos||[];
  document.querySelectorAll('.col-puesto-chk').forEach(chk=>{{chk.checked=puestosActuales.includes(chk.value);}});
  const fueraDeCatalogo=puestosActuales.filter(p=>!TIPOS_PUESTO_JS.includes(p));
  document.getElementById('col-puesto-custom').value=fueraDeCatalogo.join(', ');
  if(fueraDeCatalogo.length){{
    const chkOtro=document.querySelector('.col-puesto-chk[value="Otro"]');
    if(chkOtro)chkOtro.checked=true;
  }}
  toggleTipoPuestoPersonalizado();
  colabActsState = [
    ...(colab.actividades||[]).map(n=>({{nombre:n, activa:true}})),
    ...(colab.actividades_inactivas||[]).map(n=>({{nombre:n, activa:false}})),
  ];
  renderColabActsRows();
  document.getElementById('res-colab').classList.add('hidden');
  document.getElementById('modal-colab').classList.remove('hidden');
}}

async function guardarColab(){{
  const editando=document.getElementById('col-editando').value;
  const nombre=document.getElementById('col-nombre').value.trim();
  const puestos=Array.from(document.querySelectorAll('.col-puesto-chk:checked')).map(el=>el.value);
  const puestoCustom=document.getElementById('col-puesto-custom')?.value.trim() || '';
  const acts=colabActsState.filter(a=>a.activa).map(a=>a.nombre.trim().toUpperCase()).filter(Boolean);
  const actsInactivas=colabActsState.filter(a=>!a.activa).map(a=>a.nombre.trim().toUpperCase()).filter(Boolean);
  if(!nombre||!puestos.length||colabActsState.length===0){{showRes('res-colab','⚠ Completa el nombre, al menos un tipo de puesto y al menos una actividad.','err');return;}}
  if(puestos.includes('Otro') && !puestoCustom){{showRes('res-colab','⚠ Especifica el puesto personalizado.','err');return;}}
  const r=await fetch('/api/colaborador',{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{nombre,puestos,puesto_personalizado:puestoCustom,actividades:acts,actividades_inactivas:actsInactivas}})}});
  if(r.ok){{showRes('res-colab',editando?'✓ Colaborador actualizado.':'✓ Colaborador agregado.','ok');setTimeout(()=>location.reload(),800);}}
  else showRes('res-colab','⚠ '+(await r.json()).detail,'err');
}}
async function eliminarColab(nombre){{
  if(!confirm(`¿Desactivar a ${{nombre}}? Ya no aparecerá para registrar evaluaciones, incidencias u horas nuevas, pero su historial se conserva. Lo puedes reactivar después desde "Ver inactivos".`))return;
  await fetch(`/api/colaborador/${{encodeURIComponent(nombre)}}`,{{method:'DELETE'}});
  location.reload();
}}
async function reactivarColab(nombre){{
  await fetch(`/api/colaborador/${{encodeURIComponent(nombre)}}/activar`,{{method:'PATCH'}});
  location.reload();
}}
async function subirFoto(nombre,input){{
  const fd=new FormData();fd.append('file',input.files[0]);
  await fetch(`/api/colaborador/${{encodeURIComponent(nombre)}}/foto`,{{method:'POST',body:fd}});
  location.reload();
}}

// ── Usuarios (Configuración) ────────────────────────────────────────────
function toggleUsrPuestosBox(){{
  const rol=document.getElementById('usr-rol').value;
  document.getElementById('usr-puestos-box').classList.toggle('hidden', rol==='admin');
}}
function abrirAgregarUsuario(){{
  document.getElementById('usr-editando').value='';
  document.getElementById('modal-usuario-titulo').innerText='Agregar Usuario';
  document.getElementById('btn-guardar-usuario').innerText='Agregar Usuario';
  document.getElementById('usr-nombre').value='';
  const usuarioInput=document.getElementById('usr-usuario');
  usuarioInput.value='';
  usuarioInput.removeAttribute('readonly');
  usuarioInput.classList.remove('opacity-60');
  document.getElementById('usr-password').value='';
  document.getElementById('usr-pass-lbl').innerText='Contraseña';
  document.getElementById('usr-rol').value='equipo';
  document.querySelectorAll('.usr-puesto-chk').forEach(chk=>chk.checked=false);
  toggleUsrPuestosBox();
  document.getElementById('res-usuario').classList.add('hidden');
  document.getElementById('modal-usuario').classList.remove('hidden');
}}
function abrirEditarUsuario(usuario){{
  const u=USUARIOS_DATA.find(x=>x.usuario===usuario);
  if(!u)return;
  document.getElementById('usr-editando').value=usuario;
  document.getElementById('modal-usuario-titulo').innerText='Editar Usuario';
  document.getElementById('btn-guardar-usuario').innerText='Guardar Cambios';
  document.getElementById('usr-nombre').value=u.nombre||'';
  const usuarioInput=document.getElementById('usr-usuario');
  usuarioInput.value=u.usuario;
  usuarioInput.setAttribute('readonly','readonly');
  usuarioInput.classList.add('opacity-60');
  document.getElementById('usr-password').value='';
  document.getElementById('usr-pass-lbl').innerText='Nueva contraseña (déjalo en blanco para no cambiarla)';
  document.getElementById('usr-rol').value=u.rol;
  document.querySelectorAll('.usr-puesto-chk').forEach(chk=>{{chk.checked=(u.puestos_equipo||[]).includes(chk.value);}});
  toggleUsrPuestosBox();
  document.getElementById('res-usuario').classList.add('hidden');
  document.getElementById('modal-usuario').classList.remove('hidden');
}}
async function guardarUsuario(){{
  const editando=document.getElementById('usr-editando').value;
  const nombre=document.getElementById('usr-nombre').value.trim();
  const usuario=document.getElementById('usr-usuario').value.trim();
  const password=document.getElementById('usr-password').value;
  const rol=document.getElementById('usr-rol').value;
  const puestos_equipo=Array.from(document.querySelectorAll('.usr-puesto-chk:checked')).map(el=>el.value);
  if(!nombre||!usuario){{showRes('res-usuario','⚠ Completa el nombre y el usuario.','err');return;}}
  if(rol==='equipo' && !puestos_equipo.length){{showRes('res-usuario','⚠ Marca al menos un puesto a su cargo.','err');return;}}
  if(!editando && !password){{showRes('res-usuario','⚠ Escribe una contraseña.','err');return;}}
  const metodo = editando ? 'PUT' : 'POST';
  const url = editando ? `/api/usuario/${{encodeURIComponent(editando)}}` : '/api/usuario';
  const r=await fetch(url,{{method:metodo,headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{nombre,usuario,password:password||null,rol,puestos_equipo}})}});
  if(r.ok){{showRes('res-usuario',editando?'✓ Usuario actualizado.':'✓ Usuario agregado.','ok');setTimeout(()=>location.reload(),800);}}
  else showRes('res-usuario','⚠ '+(await r.json()).detail,'err');
}}
async function desactivarUsuario(usuario){{
  if(!confirm(`¿Desactivar a ${{usuario}}? Ya no podrá iniciar sesión, pero su cuenta se conserva y la puedes reactivar después.`))return;
  const r=await fetch(`/api/usuario/${{encodeURIComponent(usuario)}}`,{{method:'DELETE'}});
  if(r.ok) location.reload(); else alert('⚠ '+(await r.json()).detail);
}}
async function reactivarUsuario(usuario){{
  await fetch(`/api/usuario/${{encodeURIComponent(usuario)}}/activar`,{{method:'PATCH'}});
  location.reload();
}}

// ── Filtros ───────────────────────────────────────────────────────────────
function filtrarInc(){{
  const fColab    = document.getElementById('filtro-inc-colab')?.value.toUpperCase() || '';
  const fTipo     = document.getElementById('filtro-inc-tipo')?.value || '';
  const fIngresado= document.getElementById('filtro-inc-ingresado')?.value.toUpperCase() || '';
  const fEst      = document.getElementById('filtro-inc-est')?.value || '';
  const fTexto    = document.getElementById('filtro-inc-texto')?.value.toUpperCase() || '';
  const rows      = document.querySelectorAll('#body-inc tr');
  let visibles = 0;

  rows.forEach(tr => {{
    const cells = tr.querySelectorAll('td');
    if (!cells.length) return;
    const fecha     = (cells[0]?.innerText || '').toUpperCase();
    const colab     = (cells[1]?.innerText || '').toUpperCase();
    const tipo      = (cells[2]?.innerText || '');
    const resp      = (cells[3]?.innerText || '').toUpperCase();
    const obs       = (cells[4]?.innerText || '').toUpperCase();
    const estatus   = (cells[6]?.innerText || '');
    // ingresado_por no está en la tabla visible, lo buscamos en data attribute si existe
    const ingresado = tr.getAttribute('data-ingresado') || '';

    const okColab     = !fColab     || colab.includes(fColab);
    const okTipo      = !fTipo      || tipo.includes(fTipo);
    const okIngresado = !fIngresado || ingresado.toUpperCase().includes(fIngresado);
    const okEst       = !fEst       || estatus.includes(fEst);
    const okTexto     = !fTexto     || colab.includes(fTexto) || obs.includes(fTexto) || resp.includes(fTexto) || fecha.includes(fTexto) || tipo.toUpperCase().includes(fTexto);

    const visible = okColab && okTipo && okIngresado && okEst && okTexto;
    tr.style.display = visible ? '' : 'none';
    if (visible) visibles++;
  }});

  const contador = document.getElementById('filtro-inc-contador');
  if (contador) contador.innerText = visibles > 0 ? `${{visibles}} incidencia(s) encontrada(s)` : 'Sin resultados';
}}

function limpiarFiltrosInc() {{
  ['filtro-inc-colab','filtro-inc-tipo','filtro-inc-ingresado','filtro-inc-est'].forEach(id => {{
    const el = document.getElementById(id); if(el) el.value='';
  }});
  const txt = document.getElementById('filtro-inc-texto'); if(txt) txt.value='';
  filtrarInc();
}}
function filtrarTiempos(){{
  const fc=document.getElementById('filtro-tp-colab').value.toUpperCase();
  document.querySelectorAll('#body-tiempos tr').forEach(tr=>{{
    const cells=tr.querySelectorAll('td');
    if(!cells.length)return;
    tr.style.display=(!fc||(cells[1]?.innerText||'').toUpperCase().includes(fc))?'':'none';
  }});
}}

// ── KPI charts ────────────────────────────────────────────────────────────
let cE=null,cI=null,cF=null,cA=null,cT=null,cH=null;
function renderKpiCharts(){{
  const colabSel = document.getElementById('kpi-colab-sel')?.value || '';
  const anioFilt = kpiAnio;
  const mesFilt  = kpiMes;

  // Filtrar evaluaciones
  let evFilt = EVALS.filter(e=>{{
    if(colabSel && e.colaborador!==colabSel) return false;
    if(anioFilt && e.anio!==anioFilt) return false;
    if(mesFilt  && e.mes!==mesFilt)   return false;
    return true;
  }});

  // ── Cards colaborador individual ─────────────────────────────────────
  const cardsDiv = document.getElementById('kpi-cards-colab');
  if(colabSel && evFilt.length>0){{
    cardsDiv.classList.remove('hidden');
    cardsDiv.style.display='grid';
    const dias=evFilt.length;
    const incCount=incidenciasDelMes(colabSel, anioFilt, mesFilt);
    const promBruto=evFilt.reduce((a,b)=>a+b.pct,0)/dias;
    const prom=Math.max(0, promBruto - incCount*PENALIZACION_POR_INCIDENCIA_PCT).toFixed(1);
    // Mejor actividad
    const actTotals={{}};
    evFilt.forEach(e=>Object.entries(e.calificaciones).forEach(([k,v])=>{{
      if(!actTotals[k]) actTotals[k]=[];
      actTotals[k].push(v);
    }}));
    let mejorAct='—', mejorPct=0;
    Object.entries(actTotals).forEach(([k,vals])=>{{
      const p=Math.round((vals.reduce((a,b)=>a+b,0)/vals.length/5)*100);
      if(p>mejorPct){{mejorPct=p;mejorAct=k;}}
    }});
    document.getElementById('kc-dias').innerText=dias;
    const pc=document.getElementById('kc-prom');
    pc.innerText=prom+'%';
    pc.className=`text-2xl font-black font-custom ${{parseFloat(prom)>=80?'text-emerald-400':parseFloat(prom)>=60?'text-yellow-400':'text-rose-400'}}`;
    document.getElementById('kc-inc').innerText=incCount;
    document.getElementById('kc-mejor').innerText=mejorAct+' ('+mejorPct+'%)';

    // Cumplimiento de tiempos de preparación del colaborador
    const horasColab = HORAS_DATA.filter(h => h.colaborador === colabSel && h.minutos_prep !== null && h.minutos_prep !== undefined);
    const horasEnMeta = horasColab.filter(h => h.efic_prep !== null && h.efic_prep !== undefined && h.efic_prep >= 100);
    const prepEl = document.getElementById('kc-prep');
    const prepSub = document.getElementById('kc-prep-sub');
    if (horasColab.length > 0) {{
      const pctPrep = Math.round((horasEnMeta.length / horasColab.length) * 100);
      prepEl.innerText = pctPrep + '%';
      prepEl.className = `text-2xl font-black font-custom ${{pctPrep>=80?'text-emerald-400':pctPrep>=60?'text-yellow-400':'text-rose-400'}}`;
      prepSub.innerText = `${{horasEnMeta.length}}/${{horasColab.length}} rutas en tiempo`;
    }} else {{
      prepEl.innerText = '—';
      prepSub.innerText = 'sin registros de horas';
    }}
  }} else {{
    cardsDiv.classList.add('hidden');
    cardsDiv.style.display='none';
  }}

  // ── Tendencia histórica (todos los meses guardados) ──────────────────
  const histBox = document.getElementById('kpi-tendencia-hist-box');
  const evalsColabTodas = colabSel ? EVALS.filter(e=>e.colaborador===colabSel) : [];
  if(colabSel && evalsColabTodas.length>0){{
    histBox.classList.remove('hidden');
    document.getElementById('kpi-tendencia-hist-nombre').innerText=colabSel;
    const porMes={{}};
    evalsColabTodas.forEach(e=>{{
      const clave=`${{e.anio}}-${{String(e.mes).padStart(2,'0')}}`;
      if(!porMes[clave])porMes[clave]=[];
      porMes[clave].push(e.pct);
    }});
    const claves=Object.keys(porMes).sort();
    const labelsHist=claves.map(k=>{{
      const [a,m]=k.split('-').map(Number);
      return `${{MESES_ES_JS[m-1].slice(0,3)}} ${{a}}`;
    }});
    const dataHist=claves.map(k=>{{
      const [a,m]=k.split('-').map(Number);
      const vals=porMes[k];
      const raw=vals.reduce((x,y)=>x+y,0)/vals.length;
      const penal=incidenciasDelMes(colabSel,a,m)*PENALIZACION_POR_INCIDENCIA_PCT;
      return Math.max(0, raw-penal).toFixed(1);
    }});
    if(cH)cH.destroy();
    cH=new Chart(document.getElementById('chartTendenciaHist'),{{
      type:'line',
      data:{{labels:labelsHist,datasets:[{{data:dataHist,borderColor:'#eab308',backgroundColor:'rgba(234,179,8,0.15)',fill:true,tension:0.3,pointBackgroundColor:'#eab308'}}]}},
      options:{{responsive:true,maintainAspectRatio:false,
        plugins:{{legend:{{display:false}},tooltip:{{callbacks:{{label:ctx=>` ${{ctx.parsed.y}}%`}}}}}},
        scales:{{y:{{min:0,max:100,ticks:{{color:'#6b7280',font:{{size:10}},callback:v=>v+'%'}},grid:{{color:'#1f2937'}}}},
                 x:{{ticks:{{color:'#9ca3af',font:{{size:10}}}},grid:{{display:false}}}}}}
      }}
    }});
  }} else {{
    histBox.classList.add('hidden');
  }}

  // ── Gráfica 1: % promedio por colaborador ────────────────────────────
  const evalMap={{}};
  evFilt.forEach(e=>{{if(!evalMap[e.colaborador])evalMap[e.colaborador]=[];evalMap[e.colaborador].push(e.pct);}});
  const eL=Object.keys(evalMap).length?Object.keys(evalMap):['Sin datos'];
  const eD=eL.map(l=>{{
    if(!evalMap[l]) return 0;
    const raw=evalMap[l].reduce((a,b)=>a+b,0)/evalMap[l].length;
    const penal=incidenciasDelMes(l, anioFilt, mesFilt)*PENALIZACION_POR_INCIDENCIA_PCT;
    return Math.max(0, raw-penal).toFixed(1);
  }});
  const eColors=eD.map(v=>parseFloat(v)>=80?'#10b981':parseFloat(v)>=60?'#f59e0b':'#f43f5e');

  if(cE)cE.destroy();
  cE=new Chart(document.getElementById('chartEval'),{{
    type:'bar',
    data:{{labels:eL,datasets:[{{data:eD,backgroundColor:eColors,borderRadius:4}}]}},
    options:{{indexAxis:'y',responsive:true,maintainAspectRatio:false,
      plugins:{{legend:{{display:false}},tooltip:{{callbacks:{{label:ctx=>` ${{ctx.parsed.x}}%`}}}}}},
      scales:{{x:{{min:0,max:100,ticks:{{color:'#6b7280',font:{{size:10}},callback:v=>v+'%'}},grid:{{color:'#1f2937'}}}},
               y:{{ticks:{{color:'#9ca3af',font:{{size:10}}}},grid:{{display:false}}}}}}}}
  }});

  // ── Gráfica 2: Desglose por CATEGORÍAS GENERALES LUQROSS ─────────────
  // Mapa: actividad individual → categoría general
  const MAPA_CATEGORIAS = {{
    // CONTROL DE ETIQUETAS
    'REGISTRAR ETIQUETAS EN SISTEMA':           'CONTROL DE ETIQUETAS',
    'EVITAR QUIEBRES DE STOCK ETIQUETAS':       'CONTROL DE ETIQUETAS',
    'CONTROL DE SALIDAS Y ENTRADAS DE ETIQUETAS':'CONTROL DE ETIQUETAS',
    'REVISION DE CORRECTO ETIQUETADO':          'CONTROL DE ETIQUETAS',
    'ENTREGA DE ETIQUETAS QR':                  'CONTROL DE ETIQUETAS',
    'ENTREGA DE ETIQUETAS':                     'CONTROL DE ETIQUETAS',
    'ETIQUETADO CORRECTO':                      'CONTROL DE ETIQUETAS',
    'CORRECTO ETIQUETADO':                      'CONTROL DE ETIQUETAS',
    'SUPERVISION DE ETIQUETADO':                'CONTROL DE ETIQUETAS',
    // OPERATIVO
    'PRODUCTO CORRECTO':                        'OPERATIVO',
    'PREPARACIÓN DE PEDIDO':                    'OPERATIVO',
    'PREPARACION DE PEDIDO':                    'OPERATIVO',
    'CORRECTO PREPARACION DE PAQUETE':          'OPERATIVO',
    'CUIDADO AL MANEJAR MATERIAL':              'OPERATIVO',
    'SUPERVISION DE PREPARACION DE PEDIDOS':    'OPERATIVO',
    'ENTREGA DE MATERIAL EN ZONA DE PREPARACION':'OPERATIVO',
    'ACOMODO DE MATERIAL':                      'OPERATIVO',
    // REGISTROS
    'REGISTRO DIARIO DE TARIMAS':               'REGISTROS',
    'INCIDENCIAS REGISTRADAS':                  'REGISTROS',
    'REGISTRO DIARIO DE TARIMAS':               'REGISTROS',
    // LIMPIEZA ALMACEN/UNIDADES
    'LIMPIEZA DE ALMACEN':                      'LIMPIEZA ALMACEN/UNIDADES',
    'LIMPIEZA DE UNIDADES':                     'LIMPIEZA ALMACEN/UNIDADES',
    'LIMPIEZA DE PRODUCTOS':                    'LIMPIEZA ALMACEN/UNIDADES',
    'REVISION DE LIMPIEZA DE UNIDADES':         'LIMPIEZA ALMACEN/UNIDADES',
    'REVISION DE LIMPIEZA DE ALMACEN':          'LIMPIEZA ALMACEN/UNIDADES',
    // CONTEOS CICLICOS
    'CONTEOS CICLICOS':                         'CONTEOS CICLICOS',
    'PRIMERAS SALIDAS PEMPS':                   'CONTEOS CICLICOS',
    // ENTREGA DE PAQUETES/PEDIDOS
    'ENTREGA DE PEDIDOS':                       'ENTREGA DE PAQUETES/PEDIDOS',
    'ENTREGA DE PAQUETES COMPLETOS':            'ENTREGA DE PAQUETES/PEDIDOS',
    'REVISION DE MATERIAL COMPLETO':            'ENTREGA DE PAQUETES/PEDIDOS',
    'CORRECTA LIMPIEZA DE PEDIDOS':             'ENTREGA DE PAQUETES/PEDIDOS',
    'CORRECTO ETIQUETADO':                      'ENTREGA DE PAQUETES/PEDIDOS',
    // EVITAR REENVIOS
    'EVITAR REENVIOS':                          'EVITAR REENVIOS',
    'EVITAR REPROCESOS':                        'EVITAR REENVIOS',
    // CALIDAD (todo en general — se calcula como promedio global)
  }};

  const ORDEN_CATS = [
    'CONTROL DE ETIQUETAS',
    'OPERATIVO',
    'REGISTROS',
    'LIMPIEZA ALMACEN/UNIDADES',
    'CONTEOS CICLICOS',
    'ENTREGA DE PAQUETES/PEDIDOS',
    'EVITAR REENVIOS',
    'CALIDAD'
  ];

  // Acumular scores por categoría
  const catMap = {{}};
  ORDEN_CATS.forEach(c => catMap[c] = []);

  evFilt.forEach(e => {{
    Object.entries(e.calificaciones).forEach(([act, val]) => {{
      const cat = MAPA_CATEGORIAS[act.trim().toUpperCase()];
      if (cat && catMap[cat]) catMap[cat].push(val);
      // Toda actividad va a CALIDAD
      catMap['CALIDAD'].push(val);
    }});
  }});

  const catLabels = ORDEN_CATS;
  const catData   = ORDEN_CATS.map(c => {{
    const vals = catMap[c];
    return vals.length > 0 ? Math.round((vals.reduce((a,b)=>a+b,0)/vals.length/5)*100) : 0;
  }});
  const catColors = catData.map((v,i) => {{
    if (i === ORDEN_CATS.length - 1) return '#6366f1'; // CALIDAD en morado
    return v>=80?'#10b981':v>=60?'#f59e0b':'#f43f5e';
  }});

  if(cA)cA.destroy();
  cA=new Chart(document.getElementById('chartActividades'),{{
    type:'bar',
    data:{{
      labels: catLabels,
      datasets:[{{
        data: catData,
        backgroundColor: catColors,
        borderRadius: 4
      }}]
    }},
    options:{{
      indexAxis:'y', responsive:true, maintainAspectRatio:false,
      plugins:{{
        legend:{{display:false}},
        tooltip:{{callbacks:{{label:ctx=>` ${{ctx.parsed.x}}% (${{catMap[ctx.label]?.length||0}} registros)`}}}}
      }},
      scales:{{
        x:{{min:0,max:100,ticks:{{color:'#6b7280',font:{{size:10}},callback:v=>v+'%'}},grid:{{color:'#1f2937'}}}},
        y:{{ticks:{{color:'#9ca3af',font:{{size:10}}}},grid:{{display:false}}}}
      }}
    }}
  }});

  // ── Gráfica 3: Incidencias por colaborador ───────────────────────────
  let incFilt=INCIDENCIAS_DATA;
  if(colabSel) incFilt=incFilt.filter(i=>(i.colaboradores||[]).includes(colabSel));
  const incMap={{}};
  incFilt.forEach(i=>{{(i.colaboradores||[]).forEach(nombre=>{{incMap[nombre]=(incMap[nombre]||0)+1;}});}});
  const iL=Object.keys(incMap).length?Object.keys(incMap):['Sin datos'];
  const iD=iL.map(l=>incMap[l]||0);

  if(cI)cI.destroy();
  cI=new Chart(document.getElementById('chartInc'),{{
    type:'bar',
    data:{{labels:iL,datasets:[{{data:iD,backgroundColor:'#f43f5e',borderRadius:4}}]}},
    options:{{indexAxis:'y',responsive:true,maintainAspectRatio:false,
      plugins:{{legend:{{display:false}}}},
      scales:{{x:{{ticks:{{color:'#6b7280',font:{{size:10}}}},grid:{{color:'#1f2937'}}}},
               y:{{ticks:{{color:'#9ca3af',font:{{size:10}}}},grid:{{display:false}}}}}}}}
  }});

  // ── Gráfica 4: Tendencia diaria del mes ──────────────────────────────
  const diasMap={{}};
  evFilt.forEach(e=>{{diasMap[e.dia]=(diasMap[e.dia]||[]);diasMap[e.dia].push(e.pct);}});
  const dL=Object.keys(diasMap).sort((a,b)=>parseInt(a)-parseInt(b));
  const dD=dL.map(d=>(diasMap[d].reduce((a,b)=>a+b,0)/diasMap[d].length).toFixed(1));

  if(cT)cT.destroy();
  cT=new Chart(document.getElementById('chartTendencia'),{{
    type:'line',
    data:{{labels:dL.map(d=>'Día '+d),datasets:[{{
      data:dD,borderColor:'#eab308',backgroundColor:'rgba(234,179,8,0.1)',
      borderWidth:2,pointRadius:3,pointBackgroundColor:'#eab308',fill:true,tension:0.3
    }}]}},
    options:{{responsive:true,maintainAspectRatio:false,
      plugins:{{legend:{{display:false}},tooltip:{{callbacks:{{label:ctx=>` ${{ctx.parsed.y}}%`}}}}}},
      scales:{{
        x:{{ticks:{{color:'#6b7280',font:{{size:9}}}},grid:{{color:'#1f2937'}}}},
        y:{{min:0,max:100,ticks:{{color:'#6b7280',font:{{size:9}},callback:v=>v+'%'}},grid:{{color:'#1f2937'}}}}
      }}}}
  }});

  // ── Gráfica 5: Tiempo promedio de preparación desde Horas ────────────
  let horasFilt = HORAS_DATA;
  if (colabSel) horasFilt = horasFilt.filter(h => h.colaborador === colabSel);

  // Agrupar minutos_prep por colaborador
  const prepMap = {{}};
  horasFilt.forEach(h => {{
    if (h.minutos_prep === null || h.minutos_prep === undefined) return;
    if (!prepMap[h.colaborador]) prepMap[h.colaborador] = [];
    prepMap[h.colaborador].push(h.minutos_prep);
  }});

  const pL = Object.keys(prepMap).length ? Object.keys(prepMap) : ['Sin datos'];
  const pD = pL.map(l => prepMap[l] ? Math.round(prepMap[l].reduce((a,b)=>a+b,0)/prepMap[l].length) : 0);
  // Color por meta (usamos META_LOCAL como referencia base)
  const pColors = pD.map(v => v <= META_LOCAL ? '#10b981' : v <= META_PAQ ? '#f59e0b' : '#f43f5e');

  // Líneas de referencia
  let cTP = null;
  if(window._cTP) window._cTP.destroy();
  window._cTP = new Chart(document.getElementById('chartTiemposPrep'), {{
    type: 'bar',
    data: {{
      labels: pL,
      datasets: [
        {{ label:'Tiempo real (min)', data: pD, backgroundColor: pColors, borderRadius: 4 }},
        {{ label:'Meta Ruta Local', data: pL.map(()=>META_LOCAL), type:'line', borderColor:'#eab308', borderWidth:1.5, borderDash:[4,4], pointRadius:0, fill:false }},
        {{ label:'Meta Paquetería',  data: pL.map(()=>META_PAQ),   type:'line', borderColor:'#6366f1', borderWidth:1.5, borderDash:[4,4], pointRadius:0, fill:false }}
      ]
    }},
    options: {{
      indexAxis: 'y', responsive: true, maintainAspectRatio: false,
      plugins: {{ legend: {{ position:'bottom', labels:{{ color:'#9ca3af', font:{{size:9}} }} }},
                 tooltip: {{ callbacks: {{ label: ctx => ` ${{ctx.parsed.x}} min` }} }} }},
      scales: {{
        x: {{ ticks:{{color:'#6b7280',font:{{size:9}}}}, grid:{{color:'#1f2937'}} }},
        y: {{ ticks:{{color:'#9ca3af',font:{{size:10}}}}, grid:{{display:false}} }}
      }}
    }}
  }});

  // ── Gráfica 6: Eficiencia % calculada desde horas ────────────────────
  const eficPrepMap = {{}};
  horasFilt.forEach(h => {{
    if (h.minutos_prep === null || h.minutos_prep === undefined || h.minutos_prep <= 0) return;
    // Determinar meta: si el tiempo es <= 200 min asumimos ruta local, sino paquetería
    const meta = h.minutos_prep <= 200 ? META_LOCAL : META_PAQ;
    const efic = Math.round((meta / h.minutos_prep) * 100);
    if (!eficPrepMap[h.colaborador]) eficPrepMap[h.colaborador] = [];
    eficPrepMap[h.colaborador].push(efic);
  }});

  const fPL = Object.keys(eficPrepMap).length ? Object.keys(eficPrepMap) : ['Sin datos'];
  const fPD = fPL.map(l => eficPrepMap[l] ? Math.round(eficPrepMap[l].reduce((a,b)=>a+b,0)/eficPrepMap[l].length) : 0);
  const fPColors = fPD.map(v => v >= 100 ? '#10b981' : v >= 80 ? '#f59e0b' : '#f43f5e');

  if(window._cEP) window._cEP.destroy();
  window._cEP = new Chart(document.getElementById('chartEficPrep'), {{
    type: 'bar',
    data: {{ labels: fPL, datasets: [{{ data: fPD, backgroundColor: fPColors, borderRadius: 4 }}] }},
    options: {{
      indexAxis: 'y', responsive: true, maintainAspectRatio: false,
      plugins: {{ legend:{{display:false}},
                 tooltip:{{ callbacks:{{ label: ctx => ` ${{ctx.parsed.x}}% ${{ctx.parsed.x>=100?'✓ Óptimo':ctx.parsed.x>=80?'Aceptable':'Por mejorar'}}` }} }} }},
      scales: {{
        x: {{ min:0, max:130, ticks:{{color:'#6b7280',font:{{size:9}},callback:v=>v+'%'}}, grid:{{color:'#1f2937'}},
               plugins:{{ annotation:{{ annotations:{{ line1:{{ type:'line', xMin:100, xMax:100, borderColor:'#10b981', borderWidth:1, borderDash:[4,4] }} }} }} }} }},
        y: {{ ticks:{{color:'#9ca3af',font:{{size:10}}}}, grid:{{display:false}} }}
      }}
    }}
  }});
}}

// ── Helper flash ──────────────────────────────────────────────────────────
function showRes(id,msg,type){{
  const el=document.getElementById(id);
  el.className=`p-2.5 text-center text-xs font-bold rounded-xl ${{type==='ok'?'bg-emerald-500/20 text-emerald-400':'bg-red-500/20 text-red-400'}}`;
  el.innerText=msg;el.classList.remove('hidden');
}}
</script>
</body></html>"""
    return HTMLResponse(content=html)
