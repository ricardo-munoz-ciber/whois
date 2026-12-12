# Servicio WHOIS de SimpleCerts

La extensión consulta la fecha de registro de un dominio para advertir si el sitio es muy reciente.
WHOIS funciona sobre una conexión TCP al puerto 43, y una extensión de Firefox no puede abrir ese tipo de conexión:
solo puede hacer peticiones HTTP(S). Por eso la consulta la hace este pequeño servicio y la extensión le pide el resultado.

## Qué hace
1. Recibe `GET /whois?domain=dominio.com` (la extensión ya envía el dominio sin `www.`).
2. Pregunta a `whois.iana.org` cuál es el servidor WHOIS del dominio de primer nivel (`.cl` → `whois.nic.cl`, `.com` → `whois.verisign-grs.com`).
3. Consulta ese servidor y, si no trae la fecha, sigue al «Registrar WHOIS Server».
4. Si un subdominio no está registrado (`csirt.gob.cl`), prueba con el dominio padre (`gob.cl`).
5. Lee la fecha de creación en los formatos más comunes (gTLD, NIC Chile con CLT/CLST, .uk, .br, .jp, .fr, .ar) y responde:

```json
{ "dominio": "dominio.com", "dominioConsultado": "dominio.com", "servidor": "whois.verisign-grs.com", "fechaRegistro": "2015-04-10T12:00:00.000Z" }
```

Si no hay fecha, responde con un código de error y `{ "error": "mensaje" }`. La extensión muestra ese mensaje como hallazgo,
igual que antes con RDAP.

## Resguardos
- Valida el dominio antes de consultarlo (no acepta IP, saltos de línea ni caracteres extraños).
- No escribe en logs los dominios consultados. Guarda en memoria un caché de 24 h (1 h si no hubo fecha) para no repetir consultas.
- Limita a 60 consultas por minuto por dirección IP.
- Sin dependencias externas: solo Node.js 18 o superior.

## Desplegar en Render (plan gratuito)
1. Subir la carpeta `whois-api` al repositorio (o a uno propio).
2. En Render: **New → Web Service**, conectar el repositorio y, si está en una subcarpeta, indicar `whois-api` en **Root Directory**.
3. Runtime: **Node**. Build Command: `npm install`. Start Command: `npm start`. Plan: **Free**.
4. En **Settings → Health Check Path**, escribir `/health`.
5. Copiar la URL que entrega Render (por ejemplo `https://simplecerts-whois.onrender.com`) y ponerla en la constante
   `WHOIS_API_URL` al comienzo de `background.js`, terminada en `/whois`.
6. Probar en el navegador: `https://<tu-servicio>.onrender.com/whois?domain=google.cl`.

Si usan un subdominio propio (por ejemplo `api.simplecerts.cl`), se configura en **Settings → Custom Domains** y se cambia
la misma constante.

**Ojo:** el plan gratuito apaga el servicio tras unos 15 minutos sin uso y la primera consulta puede tardar hasta ~50 s
en responder. Por eso la extensión espera hasta 60 s y, mientras tanto, ya muestra el resto del análisis del certificado.

## Probar sin desplegar
Con Node.js instalado, desde la carpeta del proyecto:

    node tests/test_parser.js   # interpretación de fechas y dominios (19 casos)
    node tests/test_e2e.js      # servidor WHOIS simulado -> servicio -> getFecha() de background.js

Para usar el servicio local: `npm start` y cambiar `WHOIS_API_URL` a `http://localhost:3000/whois`.
