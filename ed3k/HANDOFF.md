# ed3k en MyMule · Cómo retomar la revisión

**19 de diciembre de 2026 · Rondas 1 y 2 del autor y revisión interna arreglados; pendiente de responderle en el issue #4 de ed3k-spec.**
El autor de eMuleQt pidió revisar el código antes de distribuir binarios.
La implementación está disponible para su revisión. Todavía no consta su visto bueno.

**Mantener ed3k separado de `master`.** Hasta recibir la validación expresa del autor,
no generar binarios para distribución ni publicar ejecutables, etiquetas, imágenes de
contenedor o artefactos descargables con ed3k. Una propuesta de prueba o un acuse
de recibo no autorizan la publicación. La decisión de integrar y publicar corresponde
al responsable de MyMule.

## Dónde está el trabajo

- [Conversación con ModderMule en r/emule](https://www.reddit.com/r/emule/comments/1ygsjcp/emuleqt_now_with_experimental_ed3k_network/).
  Se preparó una respuesta breve en inglés con el enlace al código. Al retomar,
  leer la respuesta nueva en ese hilo antes de proponer otra sesión o repetir la presentación.
- [Rama pública ed3k](https://github.com/i234dev/MyMule/tree/ed3k/ed3k) y
  [copia exacta disponible para revisión, db2ad72](https://github.com/i234dev/MyMule/tree/db2ad728ba5914a3db4397372564724e9d73d9c0/ed3k).
  Ya se subieron los 19 commits posteriores a `561a98b`. El último cambio de código
  fue `ecd1039` y `db2ad72` añadió documentación. **No aplicar el parche antiguo**
  sobre esta rama. El procedimiento con parche de `PARA-EL-AUTOR.md` solo sirve
  para reconstruir esa revisión desde la base antigua.
- [Especificación fijada en UPSTREAM.lock](https://github.com/ed3k-protocol/ed3k-spec/blob/45cbcc77bb8430adbd72d38ec95b5033cdbe2891/Protocol.md)
  del borrador 0.2, versión de protocolo 1, revisión `45cbcc7` (antes `8eddfc0`, `68fb333` y `6609a35`). Si el autor usa otra
  revisión, anotar ambas y comparar los cambios antes de modificar el código.
- [MyMule clásico v1.3.17](https://github.com/i234dev/MyMule/releases/tag/v1.3.17)
  se publicó desde `master` sin ed3k. Las opciones de eMule Security e Hispashare
  pertenecen a esa versión. Sus pruebas y binarios son independientes de esta revisión.

## Qué está probado y qué falta

| Fases del plan | Evidencia disponible | Pendiente |
|---|---|---|
| 0–3 · Transporte y mensajes | Generación reproducible, identidad Ed25519, QUIC/TLS con claves públicas crudas, datagramas UDP, Hello, protobuf y zstd. Las pruebas con OpenSSL y quinn/rustls cubren el transporte. | Verificar la sesión completa con eMuleQt en ambos sentidos. |
| 4 · Red | Kad, contactos, índice persistente con SOURCE, KEYWORD y NOTE, relés y pruebas de conectividad en entorno controlado. | El índice no anuncia ROUTER. Faltan enrutamiento completo, pruebas de carga, cambios de red y NAT independientes. |
| 5 · Archivos | Descarga multifuente y reanudación, pruebas BLAKE3 por rango, fuentes parciales, turnos y cambio de archivo. | Colas prolongadas, recuperar ofertas tras perder la sesión y reintentar con otro tamaño. |
| 6 · Coexistencia | Web y API privadas, lectura de rangos del cliente clásico y comprobación del alias eD2K. | Integrar la cola, la interfaz y las decisiones de red. Conservar la identidad clásica y sus créditos. |
| 7 · Revisión | Pruebas locales, detector de carreras y comprobaciones de aislamiento documentadas. | Revisión independiente del código nuevo, ejecución de esta revisión en Windows y macOS, ensayo con eMuleQt y validación expresa del autor. |

El plan del repositorio enumera las fases **0 a 7**. El apartado 8 de este documento
recoge notas técnicas.

En Linux se comprobaron 35 paquetes del módulo. En la prueba local, un cliente nuevo
encontró por nombre un archivo de 5.000.000 de bytes después de reiniciar el índice.
Se verificaron los bytes, la raíz BLAKE3 y el alias eD2K por IPv4 e IPv6 locales.
Ambos extremos eran MyMule. La compatibilidad con eMuleQt sigue por demostrar.
Ver [resultados y limitaciones](REVISION-PRIVADA.md).

## Al recibir la respuesta

1. Guardar la fecha, el enlace al comentario, la revisión que examinó y las observaciones.
   Si pide el código, enviar el enlace fijo de arriba. Si señala un fallo, reproducirlo
   en esa revisión y añadir una prueba de regresión antes de corregirlo en `ed3k`.
2. Si acepta probar, acordar versión de eMuleQt, red de ensayo, enlace de nodo de
   prueba y horario. Usar identidades y archivos desechables. Mantener la web y API
   en loopback. Nunca compartir claves privadas, tokens ni credenciales de las API.
3. Seguir el [guion de interoperabilidad](PARA-EL-AUTOR.md#sesión-con-emuleqt).
   Primero comprobar identidades y Hello en ambos sentidos. Transferir archivos de
   5.000.000 y 9.728.000 bytes y cotejar contenido, raíz y alias. Después probar
   búsqueda, reanudación, turnos y por último dos redes con NAT diferentes.
4. Registrar el primer desacuerdo, qué extremo inició la conexión, versiones,
   familia IP, hora UTC y resultado. Si pide cambios, devolver el enlace al commit
   corregido. Si da el visto bueno, documentar su alcance y la revisión exacta antes
   de plantear la integración. Comprobar también los requisitos de [CONTRACT.md](CONTRACT.md).

### Comprobación local al volver

Desde la raíz de la rama `ed3k`, con Go 1.27.5. La prueba de revisión usa loopback.
Ejecutar los tests en la raíz del proyecto por sí solo deja fuera el módulo anidado.

```sh
git status --short --branch
git log -1 --oneline origin/ed3k
git diff --stat db2ad72..HEAD -- ed3k/
cd ed3k
CGO_ENABLED=0 go test -count=1 -v -run '^TestPrivateReview$' ./review
```

Comprobar las líneas de IPv4 e IPv6 por separado. Si IPv6 figura como
`SKIP`, queda sin comprobar en ese equipo. Las pruebas ampliadas y el arranque
del entorno privado están en [REVISION-PRIVADA.md](REVISION-PRIVADA.md).
En la rama `ed3k`, mantener `[skip ci]` en los commits que se suban y usar solo
los flujos manuales de ed3k. No lanzar una publicación desde esta rama.

### Registro de seguimiento

| Fecha | Referencia | Resultado y siguiente paso |
|---|---|---|
| 13/12/2026 | `db2ad72` | Código fuente disponible en GitHub. A la espera del autor. |
| 17/12/2026 | `2ec3094` → `HEAD` | Revisión del autor: ~60 hallazgos (F1 y X1 graves). Todos atendidos salvo X14, N1 parcial (bloqueado por S-K1) y N9 sin la señal offline de Kad. La spec pasa a `4e1f73e`. |
| 19/12/2026 | `db9abef` → `ae13a0e` | Segunda revisión del autor (issue #4 de ed3k-spec): T10 (grave), T11, K17, K19, X16, N16, K18 y unos 30 menores. Todos atendidos. La spec pasa a `68fb333`. |
| 19/12/2026 | `ae13a0e` → `7fbcefd` | Revisión interna con 5 agentes antes de contestar: 4 graves (W1 Hello en conexión perdedora, X30 slot en subidas lentas, K23 y K24 cuotas y reparto del índice) y unos 10 medios. Todos arreglados con tests. Falta confirmar el CI 50495758643 y responder al autor. |
| 21/12/2026 | `6726a35` → `5b14434` | Tercera revisión del autor: acepta la ronda 2; nuevos D1 (límites de marcado de ip-diversity §2.5), K40–K44, T14 y publicación en Kad (§10.4) con ROUTER activado por defecto. Spec a `8eddfc0`. Revisión interna posterior: 1 grave (agotar el ledger de un ROUTER) y varios medios, arreglados. Las extensiones se rechazan (DECLINED) a la espera del autor. |
| 23/12/2026 | `17f5b63` → `67d2f94` | Cuarta revisión del autor: bloqueante E1 (un ROUTER guarda los 18 tipos de registro), D2, P1–P4, K45–K48 y quic-go 0.67.0. Spec a `45cbcc7`. Revisión interna del almacén: 5 medios, arreglados. CI e interoperabilidad en verde. |
| 26/12/2026 | `67d2f94` → `0cbe818` | Quinta revisión del autor: dos puntos menores, K49 (registro de palabra clave de tamaño 0 con raíz distinta de `BLAKE3("")`) y K50 (zona CLAIM perdida si el registro nuevo se rechaza), arreglados; también el caso análogo de PROXY y SVC. El autor autoriza por escrito publicar binarios (issue #4). |
| 26/12/2026 | rama `ed3k-integration` | Fase 6: ed3k dentro de MyMule (`internal/ed3knet`), activado por defecto para la 1.4.0 por decisión del dueño. Comparte la biblioteca con los árboles BLAKE3 guardados en disco, busca, y baja a la vez de eD2K y ed3k. La regla de aislamiento y `check-isolation.sh` dejan de aplicarse. Fusionar en `master` y etiquetar siguen necesitando su permiso. |

---

## Historial y reglas de trabajo

Las entregas y estimaciones que siguen son históricas. Para conocer las tareas
abiertas, usar el resumen anterior y la revisión privada del 13 de diciembre.
Antes de modificar el código, leer este documento y [CONTRACT.md](CONTRACT.md).

## Estado de las fases 4 a 7 el 12/12/2026

El informe [Revisión privada](REVISION-PRIVADA.md) recoge los casos reproducibles
y las limitaciones vigentes. Se han añadido mantenimiento y caché de contactos,
bootstrap HTTPS firmado, clasificación con sondas, búsqueda por índice, descargas
multifuente reanudables y una web y API de prueba. La integración usa rangos de
la API de MyMule. El punto de entrada separado requiere la etiqueta de compilación
`ed3k_review` y una red con nombre. No hay autorización para distribuir binarios.

## Historial de la primera entrega de las fases 4 a 7

El dueño autorizó la implementación de todas las fases restantes y dejó la
revisión independiente para después. Sigue vigente el embargo de publicación
de binarios con ed3k.

- `kad/` implementa IDs de enrutamiento, diversidad de contactos, búsqueda
  por familia, lectura de listas de bootstrap firmadas y almacenamiento
  de `SOURCE`, `KEYWORD` y `NOTE` para el modo índice. El contacto anunciado
  solo entra en la tabla tras un dial autenticado y un `Hello` apto.
- `nat/` observa endpoints por sitio e implementa `ReachTest`, reservas de
  relay y reenvío de `Punch`. El transporte entrega `PROBE` por un canal
  acotado y separado de QUIC. La prueba con tres nodos comprueba que la
  transferencia usa una conexión autenticada directa al destino.
- `filehash/` implementa las raíces y pruebas BLAKE3 por bloque. `transfer/`
  indexa archivos completos, calcula su alias eD2K, verifica cada bloque al
  descargar y aplica límites de cola, slots y respuestas de hashes.
- `link/` lee enlaces de archivo y nodo. `node/` une las sesiones, Kad, NAT
  y transferencias en un servicio Go dentro del módulo aislado. Su arranque
  acepta listas de semillas proporcionadas por el operador.

El estado sigue siendo parcial. Quedan por completar el mantenimiento y la
persistencia de Kad, los tipos obligatorios de registro que faltan para
anunciarse como router, la obtención y renovación automática de listas de
bootstrap, la clasificación automática a partir de `ReachTest` y la
validación del punching entre NAT reales. En transferencias faltan las fuentes
parciales, los turnos
de cola completos, la recuperación y la descarga de varias fuentes.
La integración con MyMule, su web y API y la descarga híbrida corresponden
a la siguiente entrega. La auditoría independiente sigue después de esos
cambios.

La verificación local pasó con `go vet ./...`, `go test -count=1 ./...`,
`go mod verify`, la comprobación del generador y el aislamiento de MyMule.
Se comprobaron los vectores de routing, registros firmados, listas de nodos y
árboles BLAKE3. La prueba de relay y transferencia directa también se repitió
en loopback IPv6. Los workflows agrupan la interoperabilidad de QUIC/RPK
y la vigilancia de dependencias del commit `5c8a1af`.
[Interoperabilidad](https://github.com/i234dev/MyMule/actions/runs/48907157555) ·
[Vigilancia upstream](https://github.com/i234dev/MyMule/actions/runs/48907157830).
El CI manual de `4138078` pasó en Linux, Windows y macOS, junto con
el detector de carreras, el aislamiento, el generador y el fuzzing de 5 s
por objetivo. Las ejecuciones de interoperabilidad archivaron informes de
texto.
[CI del código entregado](https://github.com/i234dev/MyMule/actions/runs/48907381093).

## Fase 3. Mensajes y sesiones

El dueño aprobó la fase 3. Los commits `b998033` y `bc12a2d` contienen la
implementación sobre el transporte de la fase 2.

- `protocol.Listen` y `protocol.Dial` entregan sesiones después de autenticar
  al peer con RPK e intercambiar `Hello` en el stream 0. Cada conexión admitida
  negocia en paralelo. Se aplican los límites del transporte y se usa la IP
  observada para el endpoint anunciado de la familia de la conexión.
- `protocol.Session.Request` y `ServeOne` implementan petición y respuesta.
  `ReadFrame` y `WriteFrame` implementan el framing, con 1 MiB como límite
  del cuerpo. El lector conserva los bytes que siguen al frame para futuros
  flujos de archivos y saltos. Los tipos sin manejador reciben `UNSUPPORTED`.
- zstd usa una trama sin magic ni diccionario en el envío. El receptor
  admite contenidos con tamaño declarado y checksum, limita la
  descompresión a 1 MiB y exige una única trama. El esquema protobuf original
  y las versiones de las herramientas están fijados en `UPSTREAM.lock`.
- QUIC-006 permite comprobar el tamaño pendiente tras FIN y esperar el ACK
  del error de un `Hello` malformado antes de cerrar con `PROTOCOL`.
  Si el transporte agota el tiempo de inactividad local con `Hello`
  pendiente, envía ese mismo código. Un peer que ya agotó su propio tiempo
  de inactividad puede observar su timeout local.

Desde `ed3k/`, las comprobaciones locales incluyen `go vet ./...`,
`go test -count=1 ./...`, `go run ./tools/upstream-sync -check` y
`./proto/generate.sh -check`. El fuzzer de frames procesó 324.002 entradas
en 30 s. La herramienta `zstd` 1.5.5 decodificó un mensaje protobuf generado
por MyMule después de restituir el magic estándar para esa herramienta.
Pasó también `sh ed3k/scripts/check-isolation.sh origin/master` desde la raíz.
Las pruebas de sesiones pasaron 100 iteraciones con el orden aleatorizado.
Una prueba local con UDP confirmó el intercambio en IPv6 y otra verificó
el cierre local con `PROTOCOL` al cumplirse los 30 s sin `Hello`.

En `bc12a2d`, la interoperabilidad de QUIC/RPK con OpenSSL y quinn/rustls
completó 13 casos con aserciones y 2 de observación.
[Resultados de interoperabilidad](https://github.com/i234dev/MyMule/actions/runs/48897604433).
La vigilancia de dependencias terminó sin avisos.
[Vigilancia upstream](https://github.com/i234dev/MyMule/actions/runs/48897603859).

Pasó el CI manual en Linux, Windows y macOS. También pasaron el detector de
carreras, el aislamiento, la regeneración de los forks y los 16 objetivos
de fuzzing de 30 s cada uno.
[Resultados del CI](https://github.com/i234dev/MyMule/actions/runs/48897603851).

Para regenerar protobuf, instala `protoc` 37.0 y ejecuta
`go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12`.
Con ambos ejecutables en el `PATH`, ejecuta `./proto/generate.sh` desde
`ed3k/`. El código de Kad, NAT traversal y transferencia corresponde a las
siguientes fases. La prueba directa de `Hello` con eMuleQt requiere un peer
de referencia.

## Correcciones de la revisión de fase 2

La revisión de fase 2 quedó atendida en `cc045ab` y `f5b5510`.
El [seguimiento](reviews/phase2/REVISION-FASE-2.md#seguimiento-de-las-correcciones)
registra los cambios de crédito UDP, admisión y drenaje, la etiqueta
`ed3k_interop` y las comprobaciones manuales sobre `f5b5510`.

## Estado actualizado de las fases 0 a 2

Las fases 0 y 1 se cerraron en `163ed2a`. El dueño del repositorio aprobó la fase 2
según la propuesta del informe de cierre. El código de la fase 2 verificado está en
`649a98b` sobre la rama `ed3k`. Las secciones siguientes documentan el traspaso
histórico de `39286c3`.

- `transport.NewTransport` usa de forma predeterminada la capa UDP de
  `internal/obfs`. El códec sigue los vectores completos de `testdata/vectors-v1.md`.
  `Config.NetworkName` selecciona la red. La etiqueta de compilación `ed3k_interop`
  habilita el perfil independiente de QUIC y RPK de la fase 1.
- Se aceptan handshakes enteros y fragmentados. El envío alterna a datagramas enteros
  tras dos intentos fragmentados por tipo de paquete largo. Los límites de
  reensamblado se aplican por origen y en el socket completo.
- El presupuesto de salida usa los bytes UDP reales. El cambio de puerto del peer
  en la misma familia vuelve a validar la ruta. Los parches QUIC-002 a QUIC-004
  conectan esa validación y la admisión con el fork. El parche QUIC-092 prueba la
  copia y población de los callbacks del fork.
- El presupuesto de conexiones cuenta handshakes autenticados antes de `Accept`,
  aplica los límites por nodo y dirección y resuelve las conexiones duplicadas,
  incluidos los reinicios y las aperturas simultáneas.

La recepción de `PROBE` queda en la frontera UDP para la futura fase de NAT traversal.
El techo actual de QUIC es de 1.200 bytes. La comprobación de entrega que precede a
`Block` corresponde a la capa de transferencia de archivos. La verificación directa
con eMuleQt necesita acceso a un peer de referencia.

La revisión local sobre Linux amd64 incluye `go vet`, 1.348 pruebas de primer nivel
correctas, seis omisiones de upstream, dos comprobaciones del generador y el
aislamiento de MyMule. El fuzzer de datagramas ejecutó 1.001.691 entradas en 30 s
sin fallos. La nueva regresión de migración falla en `0dab5ed` y pasa en `649a98b`.

La [interoperabilidad independiente](https://github.com/i234dev/MyMule/actions/runs/48874056674)
del perfil QUIC y RPK completó 13 casos con aserciones y dos de observación.
Se conservaron los informes, logs y versiones de los peers en dos artefactos de texto.
La [vigilancia de dependencias](https://github.com/i234dev/MyMule/actions/runs/48874056878)
quedó sin avisos. El punto de partida para las fases posteriores es
`ed3k/CONTRACT.md`.

El [CI manual](https://github.com/i234dev/MyMule/actions/runs/48874057068) pasó en
Linux, Windows y macOS. También pasaron el detector de carreras, el aislamiento,
la generación reproducible y 15 objetivos de fuzzing de 30 s cada uno.

---

## 1. Qué es esto

- **MyMule** es un cliente eD2K/Kad escrito en Go (módulo raíz `mymule`, GPL-3,
  https://github.com/i234dev/MyMule).
- **ed3k** es un protocolo P2P nuevo, inspirado en eD2K. Especificación de dominio público en
  https://github.com/ed3k-protocol/ed3k-spec (`Protocol.md`, `proto/ed3k.proto`, `extensions/`).
  Está fijada en `UPSTREAM.lock` (commit `6609a35`, borrador 0.2, wire version 1).
  - Transporte: QUIC v1 + TLS 1.3 con claves Ed25519 crudas (RFC 7250) sobre UDP, con una capa
    de ofuscación propia (quic-obfs).
  - Mensajes: protobuf, con compresión zstd.
  - Identidad: node ID = BLAKE3 de la clave pública.
  - Archivos: identificados por raíz BLAKE3 con bloques de 256 KiB.
  - Red: Kad propio, NAT traversal obligatorio.
- **Implementación de referencia:** eMuleQt (https://github.com/ModderMule/emule-qt, GPL-2.0).
  Su núcleo ed3k es una librería Rust ("packmule") que NO es pública.
- **Acuerdo con el autor de eMuleQt:** podemos implementar ed3k, pero quiere revisar nuestro
  código antes de que publiquemos cualquier binario que lo lleve.

## 2. Reglas que no se pueden saltar

1. **Nunca publicar un binario con ed3k** hasta que el autor de eMuleQt lo revise. MyMule
   publica binarios automáticamente al subir una etiqueta `v*` (`.github/workflows/ci.yml`).
   - No crees etiquetas.
   - No integres ed3k en `master`.
   - No hagas que el binario `mymule` enlace nada de ed3k.
2. **ed3k está aislado** en su propio módulo Go, `ed3k/` (`module mymule/ed3k`).
   - El módulo raíz no debe importarlo, y su `go.mod`/`go.sum` no deben cambiar.
   - `ed3k/scripts/check-isolation.sh master` lo comprueba: imports con todos los tags,
     `go mod tidy` y símbolos del binario. Debe dar OK siempre.
3. **El código generado no se edita a mano.** `ed3k/third_party/gen/` se regenera con
   `go run ./tools/upstream-sync`. Todo cambio va en un parche de `third_party/patches/` o en
   una regla del generador. `go run ./tools/upstream-sync -check` debe pasar.
4. **Cero criptografía propia.** Se usan solo la librería estándar de Go,
   `filippo.io/edwards25519` y `lukechampine.com/blake3`. Todo en Go puro, sin CGO.
5. **Seguridad por encima de todo.** Nada de atajos ni de cambios a la especificación (por
   ejemplo, NO usar X.509 como alternativa). Ninguna identidad se considera autenticada antes
   de verificar CertificateVerify y Finished.
6. **Commits:**
   - Autor y committer `i234dev <352620420+i234dev@users.noreply.github.com>` (ya configurado
     en el `.git/config` del repo).
   - Mensajes en inglés, cortos e imperativos.
   - Commits pequeños y coherentes.
   - Si subes la rama `ed3k`, el último commit debe llevar `[skip ci]` en el mensaje, porque
     el CI normal del repo se dispara en cualquier rama.
7. **CI de ed3k solo manual** (`workflow_dispatch`) durante el desarrollo. Antes de integrar
   la rama deben haber pasado todas las comprobaciones obligatorias.
8. **Fases:** no empieces la fase 2 sin la aprobación del usuario (el dueño del repo). Al terminar la
   fase 1 hay que entregarle un informe (sección 7).

## 2bis. La forma de trabajar, explicada (léelo aunque creas que ya lo sabes)

### A. NO PUEDE HABER NINGÚN BINARIO PÚBLICO CON ed3k. Nunca, hasta que lo autorice el autor de eMuleQt

**Por qué es tan grave.** No es una preferencia, es la condición con la que el autor de
eMuleQt nos dejó implementar su protocolo: revisa el código antes de que se publique cualquier
binario que lo lleve. Romperla rompe la relación con él y pone en la red un ed3k sin revisar.

**Cómo se publica un binario en este repo (conócelo para no dispararlo sin querer):**

1. **Una etiqueta `v*`** (`v1.3.17`, por ejemplo) dispara `.github/workflows/ci.yml`:
   - El job `release` crea una release pública en GitHub con los binarios de todas las
     plataformas, firmados (SHA256SUMS con clave Ed25519 y con cosign).
   - El job `packages` actualiza Homebrew y Scoop.
   - El job `docker` publica la imagen de contenedor.
2. **MyMule se actualiza solo.** Las instalaciones de los usuarios consultan cada día las
   releases de GitHub y ofrecen instalarlas con un botón. Un binario publicado llega a los
   usuarios en horas.
3. **Cualquier push a cualquier rama** también ejecuta `ci.yml`: compila binarios y los sube como
   *artifacts* del workflow, que cualquiera con cuenta de GitHub puede descargar en un repo
   público. Esos binarios son el `mymule` clásico. Gracias al aislamiento (regla 2) no llevan
   nada de ed3k, pero no hay que tentar a la suerte.

**Qué hacer, por lo tanto:**
- **NUNCA crees una etiqueta** (`git tag`, `gh release create`, nada parecido), por ninguna
  razón, aunque parezca inocente.
- **NUNCA integres la rama `ed3k` en `master`** ni subas código de ed3k a `master`. En master
  solo están los tres workflows manuales (`ed3k-ci.yml`, `ed3k-interop.yml`,
  `ed3k-upstream-watch.yml`), porque GitHub exige que estén en la rama principal para poder
  lanzarlos a mano. Son ficheros de configuración, no código de ed3k.
- **NUNCA hagas que el módulo raíz importe `mymule/ed3k`.** Pasa
  `ed3k/scripts/check-isolation.sh master` después de cualquier cambio que pueda afectar.
- **Sube la rama `ed3k` siempre con `[skip ci]`** en el mensaje del último commit (ver C), para
  que no se ejecute `ci.yml` ni se generen artifacts innecesarios.
- Los workflows de ed3k compilan el peer de pruebas `ed3k-peer` dentro del runner y no lo
  publican como release. No cambies eso: no añadas pasos que suban binarios de ed3k como
  artifact descargable ni como release.
- Si alguna vez dudas de si algo puede acabar publicando un binario, **no lo hagas y pregunta
  al usuario.**

### B. El papel del usuario y cómo comunicarse con él

- El usuario es el dueño del repo (cuenta de GitHub `i234dev`). **Escribe en español y quiere
  las respuestas SIEMPRE en español**; se enfada, con razón, si le contestas en inglés. Los
  commits y el código van en inglés; las conversaciones y los informes, en español.
- Decide él:
  - el paso de una fase a otra;
  - cualquier push a `master`;
  - cualquier cosa que se publique fuera.
- Pídele permiso antes de hacer push a `master` o de cualquier acción visible desde fuera,
  salvo lo que ya tiene autorizado: subir la rama `ed3k` con `[skip ci]` y lanzar a mano los
  workflows de ed3k.
- Cuando quiere un informe suele pedirlo "por correo". Si en la máquina existe el comando
  `agent-mail`, se usa siguiendo `~/MAIL-SENDING.md`, con
  `--agent MyMule --subject "…" --html-file … --text-file …`. Cuando dice "un html" quiere un
  correo HTML cuidado: tarjetas, colores, barras de progreso, todo con estilos en línea, y
  versión de texto. Nada de secretos en los correos.
- No publiques nada que contenga datos privados suyos (nombre real, correo personal, IPs de su
  red, rutas de su máquina) en el repo, que es público.

### C. Cómo se hacen los commits, paso a paso

1. **Identidad.** Autor y committer, siempre:
   `i234dev <352620420+i234dev@users.noreply.github.com>`.
   - Es el correo *noreply* de GitHub de la cuenta: atribuye los commits sin exponer un correo
     real. Todo el historial está ya con esa identidad.
   - Está en el `.git/config` local del repo. Compruébalo con `git config user.name` y
     `git config user.email`.
   - Si no está, usa `git -c user.name=i234dev -c user.email=352620420+i234dev@users.noreply.github.com commit …`.
   - Nunca uses otra identidad ni cambies la configuración global.
2. **Mensaje.** En inglés:
   - Asunto corto e imperativo, con prefijo de área (`ed3k: …`, `ed3k/identity: …`,
     `ed3k/transport: …`, `ed3k interop: …`).
   - Una línea en blanco, y un cuerpo breve que diga **por qué** (no qué líneas cambiaron).
   - Termina con el trailer, en una línea:
     `Co-Authored-By: <tu nombre de agente/modelo> <dirección noreply>`
     (nosotros usamos `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; tú pon el
     tuyo).
3. **Tamaño.** Commits pequeños y coherentes: un propósito por commit (un parche, un arreglo
   con su test, un documento). Cada commit debe compilar, y en `third_party/` debe dejar
   `-check` en verde.
   - Si cambias un parche, el mismo commit incluye el `gen/` regenerado y `gen/GENERATED`.
4. **Ramas.**
   - Trabaja en `ed3k` o en ramas que salgan de ella, y fusiona en `ed3k` con
     `git merge --no-ff` y un mensaje descriptivo.
   - Nunca reescribas la historia ya subida (nada de `push --force` en `ed3k` ni en `master`).
   - Antes de fusionar, pasa las comprobaciones de la sección 3.
5. **Push.**
   - Solo de la rama `ed3k`, y solo cuando haga falta (por ejemplo, para lanzar los workflows).
   - El commit en la punta debe llevar `[skip ci]` en el mensaje (asunto o cuerpo). Si no hay
     ninguno adecuado, añade un commit vacío:
     `git commit --allow-empty -m "ed3k: … [skip ci]"`.
   - Comprueba después con `gh run list --branch ed3k` que no se ha lanzado ningún workflow
     por `push`.
   - **Nunca** subas etiquetas. **Nunca** hagas push a `master` sin permiso explícito del
     usuario.
6. **Qué no se sube nunca:** secretos, ficheros `.env`, claves, configuraciones locales
   (`.claude/` y similares), binarios, ni cachés.

### D. Cómo hemos trabajado (y conviene mantener)

- **Contrato primero.** `ed3k/CONTRACT.md` fija la estructura, el generador, los parches y las
  reglas. Si algo del contrato cambia, se actualiza en un commit propio que diga por qué.
  Ejemplo: cuando apareció TLS-007 se añadió al contrato.
- **Upstream + parches mínimos.** Las copias de Go y quic-go son exactas y reproducibles.
  Cada diferencia es un parche numerado con una cabecera que explica por qué, qué fichero de
  upstream toca y qué efecto tiene.
  - Numeración: 000x son cambios funcionales; 009x son adaptaciones de tests, que se listan
    en `EXCLUSIONS.md`.
  - Cuanto más pequeño el parche, mejor: el autor de eMuleQt los va a revisar.
- **Probar contra lo que dice la especificación, no contra lo que hace el código.**
  - Usa los vectores oficiales.
  - Escribe tests negativos: lo que se debe rechazar, se rechaza, y con el motivo correcto.
  - Analiza mensajes reales capturados (el ClientHello byte a byte, los parámetros QUIC en
    qlog).
  - Haz fuzzing contra oráculos independientes, no contra el mismo código que se prueba.
- **Un test de regresión por cada fallo:** debe fallar antes del arreglo y pasar después.
- **Revisiones independientes.** Cada pieza sensible (identity, parches RFC 7250) la revisó
  alguien que no la había escrito, buscando fallos concretos con demostración. Se corrigió
  todo lo encontrado; las desviaciones que se aceptan se documentan.
- **Honestidad en los informes.**
  - No afirmes nada que no hayas ejecutado.
  - Distingue "probado", "compilado pero no ejecutado" e "inferido".
  - Si una prueba no se puede hacer en local (race, Windows, macOS, Docker), se hace en
    GitHub con los workflows manuales y se dice así.
- **Paralelizar lo independiente.** Por ejemplo, TLS y quic-go se hicieron a la vez. Lo que
  depende de otra pieza espera a que esa pieza esté integrada. Al trabajar en paralelo, cada
  línea de trabajo toca ficheros distintos; los conflictos en `gen/` se resuelven regenerando,
  nunca a mano.
- **Disco y cachés.** La máquina tiene poco disco: usa cachés de Go temporales y bórralas al
  terminar. Para compilar binarios "de verdad" se usa GitHub, no la máquina local.

## 3. Entorno y cómo ejecutar las cosas

- Go 1.27.5 (lo marcan `ed3k/go.mod` y el `go.mod` raíz). Todo se ejecuta desde `ed3k/`.
- La máquina original no tenía compilador C (por eso no había `-race` en local), ni Docker,
  ni OpenSSL ≥ 3.2. Esas pruebas se hacen en GitHub Actions.
- El disco es limitado: no acumules cachés de Go. Usa un GOCACHE/GOMODCACHE temporal y
  bórralo al terminar.

Comandos habituales (desde `ed3k/`):

```sh
go vet ./...
go test ./...                                   # todo el módulo ed3k (incluye las baterías upstream)
go test ./identity/ ./transport/ ./interop/...  # solo lo nuestro
go run ./tools/upstream-sync                    # regenera third_party/gen
go run ./tools/upstream-sync -check             # comprueba que gen/ es exactamente lo generado
go run ./tools/upstream-sync -no-patches -o DIR # árbol sin parches, para escribir parches nuevos
go run ./tools/upstream-watch                   # versiones nuevas y avisos de seguridad
../ed3k/scripts/check-isolation.sh master       # desde la raíz del repo
```

Workflows manuales (ya están en `master` y en la rama; se lanzan contra la rama):

```sh
gh workflow run ed3k-ci.yml --ref ed3k              # vet/test en ubuntu, windows y macos; -race; fuzz; aislamiento; -check
gh workflow run ed3k-interop.yml --ref ed3k         # interoperabilidad con OpenSSL 3.5 y quinn/rustls
gh workflow run ed3k-upstream-watch.yml --ref ed3k  # vigilancia de seguridad upstream
```

## 4. Estructura de `ed3k/`

```
ed3k/
  CONTRACT.md            reglas y diseño acordados (obligatorio leerlo)
  HANDOFF.md             este documento
  UPSTREAM.lock          versiones, commits, sumas h1 y licencias de todo lo copiado y de las dependencias
  go.mod, go.sum
  testdata/vectors-v1.md           vectores oficiales COMPLETOS de la especificación (ver §8)
  testdata/vectors-v1-excerpt.md   extracto usado por las fases 1 y 2
  scripts/check-isolation.sh       prueba de aislamiento del MyMule clásico
  tools/upstream-sync/   generador de third_party/gen (solo librería estándar)
  tools/upstream-watch/  vigilancia de versiones nuevas y vulnerabilidades (OSV), solo librería estándar
  third_party/
    README.md            procedencia, licencias, cómo regenerar y cómo escribir parches
    EXCLUSIONS.md        cada test excluido o adaptado, con su motivo
    shim/                sustitutos ESCRITOS A MANO de los paquetes internos de Go (delegan en la stdlib)
    patches/tls/         parches sobre el crypto/tls copiado
    patches/quic/        parches sobre quic-go copiado
    gen/                 GENERADO: tls/ (crypto/tls de Go 1.27.5), tlsdeps/, quic/ (quic-go v0.66.0)
  identity/              node ID, H() con BLAKE3, Ed25519 estricto, clave del nodo
  transport/             transporte QUIC y autenticación RPK (§4.1), admisión (§4.6)
  internal/obfs/         capa UDP quic-obfs (§4.3–§4.5)
  proto/                 esquema fijado y mensajes Go generados
  protocol/              framing, zstd y sesiones tras Hello (§5)
  interop/               peers independientes (OpenSSL libssl en C, quinn/rustls en Rust), el peer Go y run-case.sh
```

## 5. Lo que está hecho

### Fase 0: infraestructura (≈95 %)

- **Generador `tools/upstream-sync`:**
  - Descarga con `go mod download`, verificando las sumas h1 contra el lock y sumdb.
  - Copia `crypto/tls` de Go 1.27.5 (paquete `golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64`)
    y quic-go v0.66.0.
  - Reescribe los imports con go/parser y aplica los parches con GNU `patch` (falla ante
    cualquier conflicto o fuzz).
  - Pasa gofmt y escribe `gen/GENERATED` (hash del lock y de la serie de parches).
  - Opciones `-check`, `-o` y `-no-patches`.
- **Sustitutos (`third_party/shim`):** boring (desactivado), fips140tls (Required = false),
  fips140, hkdf (delega en `crypto/hkdf`), hmac, sha256/sha512 (solo tipos), cpu
  (`golang.org/x/sys/cpu`), godebug (lee la variable GODEBUG), y testenv, cryptotest y rand
  (solo para tests).
  - Verificado en el código de Go 1.27.5: las comprobaciones de orden de nonce de la AEAD
    TLS13/QUIC solo se ejecutan en modo FIPS, así que usar el GCM estándar es equivalente.
  - La copia no sirve en modo `GODEBUG=fips140=only` (documentado).
- **Parches de la fase 0:**

  | Parche | Qué hace | Tamaño |
  |---|---|---|
  | TLS-001 (`0001-std-aead`) | GCM de la librería estándar en vez de los tipos internos | +4/−4 |
  | TLS-006 (`0006-quic-exports`) | Exporta lo que quic-go sacaba con `go:linkname` | +33 |
  | TLS-007 (`0007-quic-test-exports`) | `QUICNextTrafficSecret`, solo para un test de quic-go | +18 |
  | QUIC-001 (`0001-use-tls-exports`) | Usa esas exportaciones en lugar de `go:linkname` | +24/−23 |
  | Parches de test 009x | Adaptan tests upstream; todo está en `EXCLUSIONS.md` | — |

- **Baterías upstream sobre las copias (local, linux/amd64):**
  - crypto/tls: 1.630 pruebas, 4 omitidas (solo FIPS), 0 fallos.
  - quic-go: 19 paquetes, 1.000 tests de primer nivel, 0 fallos.
- **Builds y vet:** `CGO_ENABLED=0` y `go vet` pasan para linux, windows, darwin y freebsd en
  amd64 y arm64.
- **Dependencias:** las versiones exactas y sus sumas h1 están en `UPSTREAM.lock`. quic-go
  subió `x/crypto` a v0.54.0 y `x/sys` a v0.47.0. Se comprobó que los paquetes de x/crypto que
  usa el TLS son idénticos byte a byte en las dos versiones.
- **`tools/upstream-watch`:**
  - Avisa de versiones nuevas de Go 1.27.x que cambien rutas copiadas, y de releases de quic-go.
  - Consulta OSV para la stdlib (filtrando los paquetes relevantes), quic-go, x/crypto, x/net,
    x/sys y todas las dependencias del lock.
  - Importante: `govulncheck` no ve el código copiado; por eso existe esta comprobación.
- **Aislamiento:** `scripts/check-isolation.sh` da OK.
- **MyMule raíz:** actualizado a Go 1.27.5 en un commit propio en master (`ff5be48`), con todos
  sus tests en verde.

### Fase 1: handshake QUIC + TLS 1.3 + RFC 7250 (≈85 %)

- **`identity/`:**
  - Funciones:
    - `H(ctx, data...)` (BLAKE3 derive_key, §0).
    - `NodeID` (§6.1), que devuelve error si la clave no tiene 32 bytes.
    - `ObfID` (§4.3).
    - `ValidatePublicKey`: 32 bytes, y < p, recodificación idéntica, en la curva y no de orden
      pequeño.
    - `ValidateKeyForX25519`: añade y ≠ ±1.
    - `VerifyStrict` (§10.7): S < L, R y A estrictos, y luego `ed25519.Verify` sin cofactor.
  - `NodeKey`: fichero PEM PKCS#8 con permisos 0600, guardado a prueba de cortes (temporal +
    hard link + fsync), rechaza symlinks, FIFOs y basura, nunca se imprime la clave privada, y
    expone `Signer()`.
  - Pasa todos los vectores oficiales del extracto. Las 5 firmas prohibidas se rechazan; el
    `ed25519.Verify` de Go acepta 3 de ellas.
  - Fuzzing contra un oráculo independiente escrito con math/big.
  - Tuvo una revisión de seguridad independiente; sus 9 hallazgos están corregidos y fusionados.
- **Parches RFC 7250 en el TLS:**

  | Parche | Contenido |
  |---|---|
  | TLS-002 (`0002-rfc7250-messages`) | Extensiones 19/20 solo en ClientHello y EncryptedExtensions; se rechazan si están mal formadas, duplicadas, no solicitadas o en cualquier otro mensaje. |
  | TLS-003 (`0003-rpk-profile`) | Perfil RPK (detalle abajo). |
  | TLS-004 (`0004-strict-ed25519`) | Ed25519 estricto en la clave del otro y en CertificateVerify, en espejo de `identity`, con un test cruzado que compara ambas implementaciones. |
  | TLS-005 (`0005-rpk-no-resumption`) | Sin tickets, PSK ni 0-RTT en modo RPK, también por la API de QUIC. |

  - Detalle de TLS-003:
    - `Config.RawPublicKeys *RawPublicKeyConfig{PrivateKey crypto.Signer, Verify func(ed25519.PublicKey) error}`,
      con Verify obligatorio.
    - Solo TLS 1.3 y solo X25519.
    - signature_algorithms = [Ed25519], sin signature_algorithms_cert, y sin SNI aunque haya
      ServerName.
    - Autenticación mutua obligatoria: el cliente exige CertificateRequest y RPK en las dos
      direcciones; el servidor exige la clave del cliente (certificate_required).
    - Nunca X.509, en ninguna dirección.
    - `ConnectionState.PeerRawPublicKey` solo se rellena después de verificar el Finished.
  - Unas 1.500 líneas de tests, con análisis byte a byte del ClientHello real, y 3 fuzzers sin
    fallos (~3 millones de ejecuciones).
- **`transport/`:**
  - `NewTransport(pc net.PacketConn, key, cfg)`: un solo puerto UDP para marcar y escuchar.
  - `Dial(ctx, *net.UDPAddr, expectedNodeID)`: solo admite direcciones IP.
  - `Listen` y `Accept`: solo entregan conexiones con el handshake completo.
  - `Conn` con `PeerNodeID` y `PeerKey`.
  - Códigos de cierre del §4.1.
  - Parámetros QUIC del §4.1:
    - QUIC v1, idle de 30 s, 64 streams bidireccionales y ninguno unidireccional
      (`MaxIncomingUniStreams = -1`; el 0 de quic-go significa 100).
    - Sin 0-RTT ni tickets.
    - Keepalive desactivado (quic-go lo recorta a idle/2, y el §4.1 quiere PING selectivo).
    - InitialPacketSize 1200 y sin PMTUD, para dejar hueco a la ofuscación.
  - Un nodo equivocado se rechaza con la alerta TLS bad_certificate antes de enviar nuestra
    clave.
  - Todo el acceso a la API RPK está en `transport/rpk.go`.
  - Tests con UDP real: handshake mutuo, nodo equivocado (el servidor nunca recibe nuestra
    clave), cliente sin RPK, ALPN, Retry, parámetros de transporte vistos en qlog, límites de
    streams, sin tickets/0-RTT y ClientHello del perfil.
- **Interoperabilidad (`interop/`):**
  - Peer C con libssl de OpenSSL 3.5 (Alpine fijada por digest).
  - Peer Rust con quinn y rustls (versiones fijadas en `Cargo.lock`).
  - Peer Go: `interop/goside/cmd/ed3k-peer`.
  - `run-case.sh` ejecuta cada caso, y `VERSIONS.md` registra versiones y digests.
  - Las comprobaciones no se limitan a que termine el handshake: tipo de certificado negociado,
    identidad esperada, versión, ALPN y grupo.

### Primera ejecución en GitHub (10/12/2026, lanzada a mano sobre la rama)

| Workflow | Resultado |
|---|---|
| ed3k-interop | **15/15 casos OK** contra OpenSSL 3.5 y quinn/rustls en los dos sentidos, incluidos los negativos (clave equivocada, X.509, sin clave) |
| ed3k-ci: race detector | OK |
| ed3k-ci: ubuntu vet+test | OK |
| ed3k-ci: aislamiento y `-check` | OK |
| ed3k-ci: **windows** | FALLA: `TestGenerateCertificates` en gen/tls ("certificates_test.go is out of date"). Casi seguro por la conversión CRLF de git (`core.autocrlf`) en el runner. |
| ed3k-ci: **macos** | FALLA: `TestConnPacketInfoSourceAddress` en `gen/quic/internal/udp` (`conn_oob_test.go:74`). Sin diagnosticar. |
| ed3k-upstream-watch | Avisos en `golang.org/x/crypto` v0.54.0 (GO-2026-5932 openpgp; GO-2026-6303, 6354 y 6355 ssh) y en `golang.org/x/net` v0.56.0 (GO-2026-5026 idna; GO-2026-6603, 6610, 6611, 6612 y 6617 http2; GO-2026-6860 y 6866 html). Son paquetes que ed3k probablemente no enlaza, pero hay que subir de versión igualmente. |

## 6. Lo que queda pendiente, por orden

### 6.1 Correcciones de la revisión de seguridad de los parches RFC 7250 (prioridad alta)

Una revisión independiente no encontró nada crítico ni grave. Hay que corregir lo siguiente,
cada cosa con un test de regresión que falle antes y pase después. Los cambios van en los
parches 0002-0005; nunca a mano en `gen/`.

- **F1 (media): `Verify` se llama antes de la prueba de posesión.**
  - Hoy `rpkPeerKey` llama a Verify al llegar el Certificate, y CertificateVerify se comprueba
    después. Un atacante sin la clave privada distingue `decrypt_error` (Verify aceptó) de
    `bad_certificate` (Verify rechazó): es un oráculo de la política de admisión.
  - Arreglo en los dos lados: al llegar el Certificate, solo las comprobaciones estructurales y
    las de clave estricta; después verificar CertificateVerify; después llamar a Verify.
  - En el cliente, Verify debe seguir ejecutándose antes de escribir ningún byte de nuestro
    Certificate. Mantén el test que demuestra que ante un nodo equivocado el cliente solo envía
    ClientHello (+CCS) y una alerta.
  - Actualiza el comentario de `RawPublicKeyConfig.Verify` y los tests con `rpkGarbageSigner`.
  - Añade un test: un atacante sin clave privada recibe la misma alerta tanto si presenta una
    clave aceptada como una rechazada, y Verify nunca se llama.
- **F2 (baja):** `ConnectionState.PeerRawPublicKey` devuelve el slice interno (`conn.go`, en la
  línea `state.PeerRawPublicKey = c.peerRawPublicKey`). Hay que devolver una copia.
- **F3 (baja):** `illegalClientHelloChange` (`handshake_server_tls13.go`) no compara las listas
  de tipos de certificado entre el ClientHello 1 y el 2 tras un HelloRetryRequest. Añadirlas.
- **F4 (baja):** si `GetConfigForClient` devuelve una configuración sin `RawPublicKeys` cuando
  la original sí la tenía, la conexión pasa en silencio a un handshake X.509 normal. Debe
  abortar.
- **F5 (baja):** el modo RPK se relee de `c.config.RawPublicKeys` en unos 15 sitios. Hay que
  capturarlo una vez por conexión (en el ClientHello, y en el servidor tras
  `GetConfigForClient`) y usar solo esa copia.
- **F6 (baja):**
  - En modo RPK el servidor no debe confirmar el server_name; el cliente debe rechazar una
    confirmación que no pidió.
  - `QUICConn.StoreSession` debe protegerse en modo RPK.
  - Documentar que quien llama debe fiarse de que el handshake se completó, no de que
    PeerRawPublicKey no sea nil.

Después: suites completas de gen/tls, gen/quic, identity, transport e interop; fuzzers RPK
(≥30 s cada uno); `-check` dos veces; `check-isolation.sh`.

### 6.2 Arreglos de CI (prioridad alta)

1. **Windows:** añadir un `ed3k/.gitattributes` (o uno raíz con alcance acotado) para que los
   árboles generados, sus entradas y los parches sean idénticos byte a byte en todos los
   sistemas (por ejemplo `third_party/gen/** -text`, o `eol=lf`). Confirma la causa en el log
   antes de elegir, y comprueba con `git add --renormalize` que no cambia el contenido.
2. **macOS:**
   - Primero averigua si el quic-go original v0.66.0 falla igual en los runners de macOS con
     Go 1.27.x: su CI, sus issues y si salta ese test en darwin. Nuestra fase 0 solo reescribió
     imports.
   - Si es un problema upstream o del runner, crea una exclusión documentada con un parche de
     test `patches/quic/0092-...` (salto solo en darwin, citando la evidencia) y añádela a
     `EXCLUSIONS.md`.
   - Si es un fallo nuestro, arregla la causa.
3. **Vulnerabilidades de x/:**
   - Comprueba qué paquetes de `x/crypto` y `x/net` enlaza de verdad el módulo ed3k
     (`go list -deps`).
   - Sube ambas a la última versión que corrija todos los avisos y actualiza `go.mod`,
     `go.sum` y la sección "x" de `UPSTREAM.lock` con el motivo.
   - Vuelve a pasar todas las baterías.
   - Mejora `upstream-watch` para que marque si cada aviso afecta a un paquete que ed3k enlaza.
     Debe seguir dando "needs attention", pero distinguiendo "not linked".
4. **Volver a ejecutar en GitHub los tres workflows** hasta que todo esté en verde.
5. Pendiente menor del CI: `ed3k-ci` ejecuta `check-isolation.sh origin/master`; revisa que
   esa base sea correcta tras los cambios en master.

### 6.3 Huecos conocidos de la fase 1, para documentar o cerrar

- El transporte no tiene un test de "cliente RPK que envía un Certificate vacío" (el hook del
  fork no está exportado). Ese caso lo cubre `TestRPKClientWithoutKey` dentro del fork.
- `Dial` vuelve en cuanto el cliente completa el handshake, antes de que el servidor lo
  confirme; quic-go no expone esa señal. Está documentado en `transport/doc.go`.
- `OnRejected` puede etiquetar como rechazada una conexión que completó el handshake pero murió
  antes de `Accept`.
- Sin clave de stateless reset. Sin keepalive selectivo. Sin el presupuesto de conexiones del
  §4.6 (es de fases posteriores).
- qlog informa de la versión de quic-go como "(devel)", porque cambió la ruta del módulo.
- El peer quinn no puede leer de rustls los tipos de certificado negociados; los indica como
  "inferred". El peer de OpenSSL sí los lee de libssl.
- Desviaciones menores de TLS-002, documentadas: el 19/20 mal ubicado da `decode_error` en
  lugar de `illegal_parameter`, y una lista con un tipo repetido se rechaza (RFC 7250 no lo
  prohíbe).

### 6.4 Informe final de las fases 0 y 1 (obligatorio antes de la fase 2)

Lo pidió el usuario al aprobar el plan. Debe contener:
- los commits realizados;
- las diferencias exactas respecto a upstream (parche a parche);
- las líneas modificadas a mano, sin contar código generado ni copiado;
- los resultados de todos los tests;
- la interoperabilidad independiente;
- el fuzzing y el race detector;
- las exclusiones de tests y su justificación;
- las limitaciones conocidas y los riesgos pendientes;
- una **propuesta técnica para la fase 2**.

Se envía por correo con el comando `agent-mail`, si existe en la máquina (lee
`~/MAIL-SENDING.md`). Si no existe, entrégaselo al usuario por el medio que use. Debe ser un
"html": un correo HTML cuidado, con una versión de texto.

**No empieces la fase 2 hasta que el usuario revise ese informe.**

## 7. Fases siguientes (para planificar; no empezar sin aprobación)

| Fase | Contenido | Peso estimado | ¿Se puede hacer sin terceros? |
|---|---|---|---|
| 2 quic-obfs | §4.3-4.6: máscara con BLAKE3 XOF, tipos DATA/HANDSHAKE/FRAGMENT/PROBE, fragmentación de 2 a 4 piezas con relleno, reensamblado con límites, anti-amplificación con bytes reales de cable (también tras una migración), datagramas de 1.200 B como máximo (+13 + relleno), presupuesto de conexiones. Necesita un enganche por conexión en el sendConn de quic-go (parche QUIC-002/003) y descartar migraciones entre familias de IP. | 11 % | Sí, con vectores de datagramas completos |
| 3 Mensajes | Framing (§5), Hello, protobuf (`proto/ed3k.proto`), zstd (§5.3), gestión de conexiones (§4.6). | 14 % | Se programa solo; para probar contra eMuleQt hace falta un nodo suyo |
| 4 Red | Kad (§10), registros firmados (§10.7), bootstrap, NAT traversal (§9), IPv6 (§8). | 22 % | Igual que la 3 |
| 5 Transferencia | Archivos (§7, §12): árbol BLAKE3, bloques de 256 KiB, colas, alias eD2K (§7.4, §14). | 17 % | Sí, hay vectores del árbol |
| 6 Integración | Ajuste, web, API, descargas híbridas, puertos (§14.1); cero regresiones en eD2K/Kad. | 11 % | Sí |
| 7 Auditoría | Revisión final, y entrega del código al autor de eMuleQt para su revisión antes de publicar. | 9 % | La revisión del autor no |

En el traspaso de las fases 0 y 1 se estimó un avance total del proyecto de ~14 %.

## 8. Información útil y trampas conocidas

- **Vectores de prueba:** el fichero completo `tests/vectors-v1.md` NO está en el repositorio
  público de la especificación; lo envió el autor de eMuleQt. Está entero en
  `ed3k/testdata/vectors-v1.md`: 35 secciones, desde la identidad y la ofuscación hasta el
  árbol BLAKE3, zstd, Kad, sets, salas, etc. Úsalo en todas las fases.
  `ed3k/testdata/vectors-v1-excerpt.md` es solo el extracto que usaron los tests de las fases
  1 y 2 (mismos valores).
- **Referencias de diseño, solo de lectura** (fijadas en el lock):
  - quic-go-ton (https://github.com/xssnick/quic-go-ton, `f2ad8f9`): el diseño RPK base.
    Tiene fallos conocidos: Verify opcional, acepta un servidor sin CertificateRequest, y su
    `checkForResumption` no comprueba RPK.
  - go-iroh (https://github.com/tmc/go-iroh, `a49b25e`): enfoque de shims y futura
    reanudación. Fallos: `client_certificate_type` en CertificateRequest y vuelta a X.509.
  - No copiar código de ninguno de los dos sin anotar la procedencia.
- **Trampas de quic-go:**
  - `MaxIncomingUniStreams = 0` significa 100; usa -1.
  - KeepAlivePeriod se recorta a idle/2.
  - `setTLSConfigServerName` rellena el ServerName si está vacío; el fork RPK nunca envía SNI.
  - En la versión de Go del módulo, el TLS manda por defecto shares X25519MLKEM768 + P-384;
    el perfil ed3k fija `CurvePreferences = [X25519]`.
- **Trampas de tests:** usa TCP o UDP de loopback con deadlines en lugar de `net.Pipe`, que se
  bloquea cuando falla un handshake.
- **Trampa del generador:** el árbol de `-no-patches` no compila (le falta TLS-001); solo sirve
  para escribir parches.
- **Worktrees de git:** si trabajas con worktrees, comprueba que parten de la rama `ed3k` y no
  de `master`.
- **x/sync y qpack** no son dependencias: solo los usan http3 e integrationtests, que no se
  copian.
