# anticiber

Plataforma web profesional de **Inteligencia de Amenazas en Tiempo Real** orientada a ciberseguridad defensiva, monitorización SOC y análisis de IOCs.

## Descripción

`anticiber` unifica en una sola interfaz:

- IPs maliciosas.
- URLs de phishing/malware.
- Botnets y C2.
- Ataques detectados en logs Nginx.
- Analizador IA de IOCs (Groq + fallback local).
- Vigilancia OSINT defensiva autorizada.
- Muestras recientes de malware (metadatos).
- Histórico exportable y sistema de alertas.
- Configuración de integraciones por servicio.

> Enfoque estrictamente defensivo y legal. No incluye explotación ofensiva ni automatización dañina.

## Capturas / placeholders

- Dashboard principal: `frontend/app/page.tsx`
- Módulo IPs: `frontend/app/ips/page.tsx`
- Módulo Logs Nginx: `frontend/app/server-attacks/page.tsx`
- Configuración de integraciones: `frontend/app/settings/page.tsx`

## Stack tecnológico

- Frontend: Next.js + TypeScript + Tailwind CSS + Recharts.
- Backend: FastAPI + Pydantic + SQLAlchemy.
- Base de datos:
  - Desarrollo local rápido: SQLite.
  - Docker Compose: PostgreSQL.
- Integración externa: AbuseIPDB, OTX, VirusTotal, MalwareBazaar, ThreatFox, URLhaus, Feodo Tracker, Groq.

## Estructura del proyecto

```text
.
├─ backend/
│  ├─ app/
│  │  ├─ api/routes/
│  │  ├─ core/
│  │  ├─ db/
│  │  ├─ models/
│  │  ├─ schemas/
│  │  ├─ services/
│  │  └─ utils/
│  ├─ requirements.txt
│  └─ Dockerfile
├─ frontend/
│  ├─ app/
│  ├─ components/
│  ├─ lib/
│  ├─ package.json
│  └─ Dockerfile
├─ docker-compose.yml
└─ .env.example
```

## Requisitos

- Python 3.9+.
- Node.js 20+.
- npm 10+.
- Docker + Docker Compose (opcional recomendado).

## Instalación local (sin Docker)

1. Copiar variables:

```bash
cp .env.example .env
```

2. Backend:

```bash
python -m pip install -r backend/requirements.txt
cd backend
uvicorn app.main:app --reload --port 8000
```

3. Frontend:

```bash
cd frontend
npm install
npm run dev
```

4. Abrir:

- Frontend: [http://localhost:3000](http://localhost:3000)
- Backend: [http://localhost:8000/docs](http://localhost:8000/docs)

## Uso con Docker Compose

1. Copiar variables:

```bash
cp .env.example .env
```

2. Levantar:

```bash
docker compose up --build
```

3. Servicios:

- Frontend: [http://localhost:3000](http://localhost:3000)
- Backend: [http://localhost:8000/docs](http://localhost:8000/docs)
- PostgreSQL: `localhost:5432`

## Variables de entorno

```env
ABUSEIPDB_API_KEY=
OTX_API_KEY=
VIRUSTOTAL_API_KEY=
MALWAREBAZAAR_API_KEY=
GROQ_API_KEY=
GROQ_MODEL=llama-3.3-70b-versatile
DATABASE_URL=
NGINX_LOG_PATH=
```

## Cómo conseguir API keys

- AbuseIPDB: [abuseipdb.com](https://www.abuseipdb.com) -> API -> Create Key.
- AlienVault OTX: [otx.alienvault.com](https://otx.alienvault.com) -> Settings -> API Key.
- VirusTotal: [virustotal.com](https://www.virustotal.com) -> Perfil -> API Key.
- MalwareBazaar: [auth.abuse.ch](https://auth.abuse.ch) -> Register.
- Groq: [console.groq.com](https://console.groq.com) -> API Keys.

## Modo demo

El sistema funciona sin claves gracias a seeding de datos demo realistas:

- IPs, URLs, phishing, C2, logs, malware, OSINT y alertas.
- Visible en dashboard y tablas.
- Ideal para demos y validación funcional del MVP.

## API principal (resumen)

- Dashboard: `/api/dashboard/*`
- IPs: `/api/ips/*`
- URLs: `/api/urls/*`
- Phishing: `/api/phishing/*`
- C2: `/api/c2/*`
- Logs servidor: `/api/server-logs/*`
- IOC IA: `/api/ioc/*`
- OSINT: `/api/osint/*`
- Malware: `/api/malware/*`
- Histórico: `/api/history/*`
- Configuración: `/api/config/*`
- Alertas: `/api/alerts/*`

## Analizador de IOCs

- Entrada libre: IP, URL, dominio, hash, email, user-agent, línea de log.
- Detección automática de tipo.
- Enriquecimiento multi-fuente.
- Scoring de riesgo (0-100).
- Análisis IA con Groq (fallback local si falta API key).

## Analizador de logs Nginx

- Subida de `access.log`.
- Lectura desde ruta local configurable (`NGINX_LOG_PATH`).
- Reglas defensivas para SQLi, RCE, fuerza bruta, path traversal, etc.
- Eventos normalizados + severidad + recomendación.

## Limitaciones actuales

- Persistencia de API keys en DB sin cifrado fuerte (MVP local); recomendado integrar secreto cifrado/KMS en producción.
- Algunos conectores externos usan fallback demo si no hay clave.
- Scheduler básico activo para sync periódico de feeds (URLs/C2/Malware) cada 30 minutos; recomendable externalizar en cola/worker dedicado para producción.

## Aviso ético y legal

Esta plataforma es exclusivamente para **detección, monitorización y análisis defensivo**.  
Debe usarse únicamente en activos propios o con autorización expresa.

## Roadmap

- Fase 3: scheduler interno + colas para sync continuo.
- Fase 3: autenticación/roles multiusuario.
- Fase 3: cifrado de secretos en reposo.
- Fase 4: correlación avanzada SIEM + STIX/TAXII.
- Fase 4: playbooks automáticos de respuesta defensiva.
