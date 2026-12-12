/* SimpleCerts – servicio de consulta WHOIS
   La extensión no puede abrir conexiones TCP al puerto 43 (WHOIS), así que este servicio hace la consulta
   y devuelve solo la fecha de registro del dominio, ya interpretada.

   GET /whois?domain=dominio.com  ->  200 { dominio, dominioConsultado, servidor, fechaRegistro }
                                  ->  4xx/5xx { error }
   GET /health                     ->  200 "ok" (para el chequeo de salud de Render)

   Privacidad: no registra en logs los dominios consultados y solo guarda en memoria un caché temporal. */
"use strict";

const http = require("http");
const net = require("net");

const PORT = Number(process.env.PORT) || 3000;
const IANA_HOST = process.env.WHOIS_IANA_HOST || "whois.iana.org";
const WHOIS_PORT = Number(process.env.WHOIS_PORT) || 43; // solo se cambia para pruebas locales
const TIMEOUT_MS = 8000;
const MAX_RESPONSE_BYTES = 200 * 1024;
const CACHE_OK_MS = 24 * 60 * 60 * 1000;   // la fecha de registro no cambia: 24 h
const CACHE_FAIL_MS = 60 * 60 * 1000;      // dominios sin fecha: 1 h
const CACHE_MAX = 5000;
const RATE_LIMIT_PER_MIN = 60;

// ---------------------------------------------------------------- consulta WHOIS (TCP, puerto 43)

function whoisQuery(server, query) {
  return new Promise(function (resolve, reject) {
    const chunks = [];
    let size = 0;
    const socket = net.createConnection({ host: server, port: WHOIS_PORT });
    socket.setTimeout(TIMEOUT_MS);
    socket.on("connect", function () { socket.write(query + "\r\n"); });
    socket.on("data", function (chunk) {
      size += chunk.length;
      if (size > MAX_RESPONSE_BYTES) { socket.destroy(); reject(new Error("Respuesta WHOIS demasiado grande")); return; }
      chunks.push(chunk);
    });
    socket.on("timeout", function () { socket.destroy(); reject(new Error("El servidor WHOIS " + server + " no respondió a tiempo")); });
    socket.on("error", function (e) { reject(new Error("Error al conectar con " + server + ": " + e.message)); });
    socket.on("end", function () { resolve(Buffer.concat(chunks).toString("utf8")); });
  });
}

// Servidor WHOIS de cada TLD, según IANA (se guarda en memoria).
const tldServers = new Map();

async function serverForTld(tld) {
  if (tldServers.has(tld)) return tldServers.get(tld);
  const text = await whoisQuery(IANA_HOST, tld);
  const m = text.match(/^whois:\s*(\S+)/im);
  if (!m) throw httpError(404, "El dominio ." + tld + " no tiene servidor WHOIS público");
  tldServers.set(tld, m[1].toLowerCase());
  return m[1].toLowerCase();
}

// Algunos servidores necesitan un formato de consulta propio.
function formatQuery(server, domain) {
  if (server === "whois.jprs.jp") return domain + "/e"; // respuesta en inglés
  if (server === "whois.denic.de") return "-T dn,ace " + domain;
  return domain;
}

const NOT_FOUND = /no match|not found|no entries found|no data found|status:\s*(free|available)|not been registered|no existe|is available for registration|no object found/i;

// ---------------------------------------------------------------- interpretación de la fecha

// Nombres del campo «fecha de creación» en los distintos registros (en minúsculas).
const CREATION_KEYS = new Set([
  "creation date", "created on", "created", "created date", "domain created", "creation-date",
  "domain registration date", "domain create date", "domain name commencement date",
  "registered on", "registered", "registered date", "registration time", "registration date",
  "record created", "fecha de creacion", "fecha de creación", "登録年月日"
]);

// Zonas horarias que aparecen como abreviatura (NIC Chile usa CLT/CLST).
const TZ = { Z: "+00:00", UTC: "+00:00", GMT: "+00:00", CLT: "-04:00", CLST: "-03:00",
  JST: "+09:00", CET: "+01:00", CEST: "+02:00", EST: "-05:00", EDT: "-04:00", PST: "-08:00", PDT: "-07:00" };
const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
  ene: 1, abr: 4, ago: 8, dic: 12 };

function buildDate(y, mo, d, h, mi, s, offset) {
  const t = Date.UTC(+y, +mo - 1, +d, +(h || 0), +(mi || 0), +(s || 0));
  let off = 0;
  if (offset) {
    const m = String(offset).match(/^([+-])(\d{2}):?(\d{2})$/);
    if (m) off = (m[1] === "-" ? -1 : 1) * (+m[2] * 60 + +m[3]) * 60000;
  }
  const date = new Date(t - off);
  const y0 = date.getUTCFullYear();
  if (isNaN(date.getTime()) || y0 < 1985 || y0 > new Date().getUTCFullYear() + 1) return null;
  if (+mo < 1 || +mo > 12 || +d < 1 || +d > 31) return null;
  return date;
}

function parseWhoisDate(raw) {
  let s = String(raw).replace(/#.*$/, "").replace(/\(.*?\)/g, "").trim();
  // Zona horaria escrita como abreviatura al final («2002-10-22 17:48:23 CLST»).
  let offset = null;
  const tz = s.match(/\s+([A-Z]{1,5})$/);
  if (tz && TZ[tz[1]]) { offset = TZ[tz[1]]; s = s.slice(0, tz.index).trim(); }
  let m;
  // 2023-08-14T07:01:31Z · 2023-08-14 07:01:31.0 · 2023-08-14 · 2023/08/14
  if ((m = s.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[T\s]+(\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?)?\s*(Z|[+-]\d{2}:?\d{2})?/i))) {
    const o = m[7] ? (m[7].toUpperCase() === "Z" ? "+00:00" : m[7]) : offset;
    return buildDate(m[1], m[2], m[3], m[4], m[5], m[6], o);
  }
  // 20010101 (registro de Brasil)
  if ((m = s.match(/^(\d{4})(\d{2})(\d{2})\b/))) return buildDate(m[1], m[2], m[3], 0, 0, 0, offset);
  // 01-Jan-2000 · 01 Jan 2000 · 01-ene-2000
  if ((m = s.match(/^(\d{1,2})[-\s]([A-Za-z]{3})[a-z]*[-\s](\d{4})/))) {
    const mo = MONTHS[m[2].toLowerCase()];
    return mo ? buildDate(m[3], mo, m[1], 0, 0, 0, offset) : null;
  }
  // «before Aug-1996» (Nominet, dominios .uk antiguos): se usa el primer día de ese mes como cota máxima
  if ((m = s.match(/^(?:before\s+)?([A-Za-z]{3})[a-z]*[-\s](\d{4})$/i))) {
    const mo = MONTHS[m[1].toLowerCase()];
    return mo ? buildDate(m[2], mo, 1, 0, 0, 0, offset) : null;
  }
  // 01.02.2000 · 01/02/2000 (día primero)
  if ((m = s.match(/^(\d{1,2})[./](\d{1,2})[./](\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?/))) {
    return buildDate(m[3], m[2], m[1], m[4], m[5], m[6], offset);
  }
  // Último recurso: formatos que entiende JavaScript («Mon Jan 01 2000 …»)
  const d = new Date(s);
  return isNaN(d.getTime()) ? null : buildDate(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate(),
    d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), null);
}

// Devuelve la primera fecha de creación del texto WHOIS (la primera es la del dominio; las siguientes
// suelen ser de contactos, como en el registro de Brasil).
function extractCreationDate(text) {
  for (const line of String(text).split(/\r?\n/)) {
    let key = null, value = null, m;
    if ((m = line.match(/^\s*\[([^\]]+)\]\s+(.+)$/))) { key = m[1]; value = m[2]; }        // formato JPRS: [Created on] 2001/01/01
    else if ((m = line.match(/^\s*([^:]{2,60}?)\s*:\s*(.+)$/))) { key = m[1]; value = m[2]; }
    if (!key || !value) continue;
    if (!CREATION_KEYS.has(key.trim().toLowerCase())) continue;
    const date = parseWhoisDate(value);
    if (date) return date;
  }
  return null;
}

// ---------------------------------------------------------------- dominio a consultar

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function normalizeDomain(input) {
  const d = String(input || "").trim().toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  return DOMAIN_RE.test(d) ? d : null;
}

// sub.dominio.cl -> [sub.dominio.cl, dominio.cl]: si el subdominio no está registrado, se prueba el dominio padre.
function candidates(domain) {
  const labels = domain.split(".");
  const out = [];
  for (let i = 0; i <= labels.length - 2 && out.length < 3; i++) out.push(labels.slice(i).join("."));
  return out;
}

async function lookupRegistrationDate(domain) {
  const tld = domain.split(".").pop();
  const server = await serverForTld(tld);
  let lastError = null;
  for (const candidate of candidates(domain)) {
    const text = await whoisQuery(server, formatQuery(server, candidate));
    let date = extractCreationDate(text);
    if (!date) {
      // Registro «delgado»: seguir al servidor WHOIS del registrador si lo indica.
      const ref = text.match(/^\s*Registrar WHOIS Server:\s*(?:whois:\/\/)?([a-z0-9.-]+)/im);
      if (ref && ref[1].toLowerCase() !== server) {
        try { date = extractCreationDate(await whoisQuery(ref[1].toLowerCase(), candidate)); } catch (e) { lastError = e; }
      }
    }
    if (date) return { dominioConsultado: candidate, servidor: server, fechaRegistro: date.toISOString() };
    lastError = httpError(NOT_FOUND.test(text) ? 404 : 422,
      NOT_FOUND.test(text) ? "El dominio no figura en el registro WHOIS" : "El registro WHOIS no publica la fecha de creación de este dominio");
  }
  throw lastError || httpError(404, "No se encontró la fecha de registro");
}

// ---------------------------------------------------------------- servidor HTTP

function httpError(status, message) { const e = new Error(message); e.status = status; return e; }

const cache = new Map();
const rate = new Map();

function rateLimited(ip) {
  const now = Date.now();
  const r = rate.get(ip);
  if (!r || r.reset < now) { rate.set(ip, { count: 1, reset: now + 60000 }); return false; }
  r.count++;
  return r.count > RATE_LIMIT_PER_MIN;
}

function send(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(body));
}

const httpServer = http.createServer(async function (req, res) {
  const url = new URL(req.url, "http://localhost");
  if (req.method === "OPTIONS") return send(res, 204, {});
  if (req.method !== "GET") return send(res, 405, { error: "Método no permitido" });
  if (url.pathname === "/health") { res.writeHead(200, { "Content-Type": "text/plain" }); return res.end("ok"); }
  if (url.pathname !== "/whois") return send(res, 404, { error: "Ruta no encontrada" });

  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  if (rateLimited(ip)) return send(res, 429, { error: "Demasiadas consultas; intenta en un minuto" });

  const domain = normalizeDomain(url.searchParams.get("domain"));
  if (!domain) return send(res, 400, { error: "Dominio no válido" });

  const hit = cache.get(domain);
  if (hit && hit.expires > Date.now()) return send(res, hit.status, hit.body);

  let status, body;
  try {
    const r = await lookupRegistrationDate(domain);
    status = 200;
    body = Object.assign({ dominio: domain }, r);
  } catch (e) {
    status = e.status || 502;
    body = { dominio: domain, error: e.message };
  }
  if (status !== 502) { // los errores de red no se guardan: se reintenta en la próxima visita
    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
    cache.set(domain, { status, body, expires: Date.now() + (status === 200 ? CACHE_OK_MS : CACHE_FAIL_MS) });
  }
  send(res, status, body);
});

if (require.main === module) {
  httpServer.listen(PORT, function () { console.log("Servicio WHOIS de SimpleCerts escuchando en el puerto " + PORT); });
}

module.exports = { parseWhoisDate, extractCreationDate, normalizeDomain, candidates, httpServer };
