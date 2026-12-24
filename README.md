# Jieyou en Argentina: el kit detrás de varios Movistar falsos

Sniffer Beagle · 24 de diciembre de 2026

Varios sitios que imitan a Movistar Argentina comparten el mismo código y dos servidores. Ese código coincide con el de una página falsa de Vodafone Irlanda que lleva escrito el nombre del kit: **Jieyou**.

Google describió Jieyou en noviembre de 2026 como una plataforma china de phishing por suscripción, vista desde marzo ([informe de GTIG](https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold)). Ese informe no publica indicadores técnicos. Acá van algunos, con sus pruebas.

> Los dominios están desactivados con `[.]`. No se publican las claves de acceso del kit ni su código completo.

## Hallazgos

| # | Hallazgo | Prueba | Certeza |
|---|---|---|---|
| 1 | El kit es Jieyou | Nombre en el código y en un certificado | Alta |
| 2 | Tres instalaciones usan la misma segunda etapa | 1 línea distinta sobre 8.376 | Alta |
| 3 | Un operador puede cambiar la pantalla de la víctima en vivo | Código | Alta: la función existe. No se observó en uso |
| 4 | Puede enviar datos antes de que la víctima apriete un botón | Código | Alta: la función existe. Depende de cada campo |
| 5 | La campaña también apuntaría a Personal y Mercado Pago | Nombres de dominio en certificados | Media: no se vio el contenido |

## 1. Por qué es Jieyou

**La plantilla sin camuflar.** El HTML de `vodafoner[.]top` ([escaneo](https://urlscan.io/result/01a24cd5-6415-768c-b98b-1d3e04a4dfba/)) contiene:

```js
window.__TPL__ = "JIEYOUTEMPLATE-20261202185155-KTGQ";
window.__OFFICIAL_WEBSITE__ = "https://www.vodafone.ie/";
```

También usa nombres con el prefijo `jy`, como `_jy_uid` y `__jySha256Hex`.

**El certificado.** `movistarvc[.]cc` está en el mismo servidor que otras copias de Movistar. Presentó un certificado autofirmado cuyo sujeto y emisor son `jieyou-ip-default`, válido desde el 11/12/2026 ([escaneo](https://urlscan.io/result/01a27e2e-04d0-74a4-9452-03f420f48262/)). En ese escaneo la página devolvió 404, así que esta prueba vincula al servidor, no a su contenido.

**El código compartido.** Las páginas de Movistar cambian el prefijo `jy` por otro en cada instalación, pero conservan la estructura, las rutas y este comentario en chino:

```css
/* 原生 select 可控基线：与编辑器画布对齐 […] */
```

En español: "base controlable para el select nativo, alineada con el lienzo del editor".

## 2. La misma segunda etapa

La página inicial casi no tiene contenido. Resuelve una prueba de cómputo con SHA-256, abre un WebSocket y recién ahí recibe la página falsa y un segundo script de unos 316 KB.

| Dominio | Prefijo | Plantilla | SHA-256 de la segunda etapa | Escaneo |
|---|---|---|---|---|
| movistarcc[.]cc | `m7t3` | 2 | `398faa3adbcd1726…261b01260` | [urlscan](https://urlscan.io/result/01a26279-9ba1-748f-9cab-bee9950de64a/) |
| movistarj[.]top | `m7t3` | 2 | `398faa3adbcd1726…261b01260` | [urlscan](https://urlscan.io/result/01a260cc-c008-7032-bfb1-369c93bd54b1/) |
| movistard[.]cc | `m7kd` | 1 | `a69728eacc964a8e…f6a94343` | [urlscan](https://urlscan.io/result/01a26507-00fa-72b9-ba5b-3ffaabee71d8/) |
| movistarni[.]cc | `vvdn` | 3 | `af3890878df26f1c…39e0b3a3` | [urlscan](https://urlscan.io/result/01a2748c-a95f-7689-8a60-f4b0d81e57d6/) |

Las dos primeras son idénticas byte a byte. Las otras parecen distintas por la ofuscación. Al desofuscarlas e igualar los prefijos y los nombres de variables, queda **una sola línea diferente sobre 8.376**: una clave de desarrollo propia de cada instalación.

[`comparar_etapas.py`](comparar_etapas.py) repite la comparación. Los hashes completos están en [`iocs.csv`](iocs.csv).

La segunda etapa de la muestra de Vodafone no se capturó.

## 3. Un operador del otro lado

El script espera órdenes del servidor. Una de ellas, `navigate`, cambia la pantalla que ve la víctima. Fragmento con nombres legibles:

```js
socket.on("instruct", msg => ejecutarOrden(msg.payload || msg, "ws"));
```

El operador recibe además un estado, en chino, del campo que se está completando:

| Campo | Texto para el operador | Traducción |
|---|---|---|
| `CardNumber` | 卡号输入中 | ingresando número de tarjeta |
| `CardCVC` | CVV输入中 | ingresando CVV |
| `VerificationCode` | 验证码输入中 | ingresando código de verificación |
| `PassportImg` | 护照图片上传中 | subiendo foto del pasaporte |

Esto permite pedir un código por SMS justo cuando el operador lo necesita. Las páginas capturadas de Movistar solo muestran el primer paso, que pide el mail o el número de línea. El resto son funciones que el motor trae.

## 4. Datos que salen sin apretar "Enviar"

Los campos marcados para sincronizar se envían 300 ms después de la última tecla. Los códigos de verificación marcados se envían sin esa espera:

```js
if (campo.dataset.m7t3Sync === "true" || esFechaDeNacimiento) {
  if (esCodigoDeVerificacion) sincronizar(nombre, valor);
  else sincronizarConEspera(nombre, valor);   // 300 ms
}
```

En las páginas capturadas, los campos visibles de mail y teléfono **no** tenían esa marca.

Los datos se cifran con AES-256-GCM y RSA-OAEP antes de salir, con una clave pública que el script pide a `/api/crypto/key`. Quien solo mire el tráfico no puede leerlos.

El kit también bloquea F12, Ctrl+U y el clic derecho. Si detecta la extensión SingleFile, redirige a Google.

## 5. Infraestructura

Todo está en Tencent (AS132203), geolocalizado en São Paulo.

| Servidor | Marca imitada | Dominios escaneados | Otros nombres en certificados |
|---|---|---|---|
| [43.164.194.154](https://urlscan.io/ip/43.164.194.154) | Movistar | 11 | 9 |
| [43.164.198.153](https://urlscan.io/ip/43.164.198.153) | Movistar | 4 | 8 |
| 43.164.196.19 | Vodafone Irlanda | 1 | sin revisar |

De los 15 dominios de Movistar escaneados, 7 seguían resolviendo el 24/12/2026.

Entre los 17 nombres restantes hay variantes de **Personal** (`personalo[.]cc`, `personalxr[.]cc`) y una de **Mercado Pago** (`mercadopagoar[.]cc`). urlscan los asocia a estos servidores por sus certificados. No se vio qué mostraban, así que conviene tratarlos como sospechosos y no como phishing confirmado.

La lista completa está en [`iocs.csv`](iocs.csv).

## Cómo detectarlo

- **Rutas:** `/ws/user?nonce=`, `/api/ws/reconnect-nonce`, `/api/crypto/key?customerId=`, `/api/customer/state-sync`
- **Variables:** `window.__<prefijo>_POW_SEED__` y `window.__<prefijo>_POW_DIFF__`. No conviene buscar un prefijo fijo, porque cambia.
- **Certificado:** sujeto o emisor `jieyou-ip-default`
- **YARA:** [`jieyou_kit.yar`](jieyou_kit.yar) detecta las 5 muestras de este informe. Falta probarla contra un conjunto grande de páginas legítimas.

## Si cargaste datos en una de estas páginas

1. Si pusiste una tarjeta, llamá al banco y pedí que la bloqueen.
2. Cambiá la contraseña desde la app o el sitio oficial.
3. Si entregaste un código por SMS, avisá enseguida a la empresa que te lo mandó.

## Método y límites

- Análisis estático de páginas guardadas por urlscan.io. No se cargaron datos ni se interactuó con los servidores.
- No se comprobó si el kit filtra visitas por país. El código envía el idioma y la zona horaria, pero la decisión la toma el servidor.
- No se vio el recorrido completo de una víctima ni el panel del operador.
- No hay datos sobre quién opera la campaña ni sobre cuántas personas afectó.

Los servidores se reportaron a Tencent el 24/12/2026.
